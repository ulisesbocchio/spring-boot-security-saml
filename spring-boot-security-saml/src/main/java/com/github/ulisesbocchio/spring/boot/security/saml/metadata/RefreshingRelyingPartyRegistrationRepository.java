package com.github.ulisesbocchio.spring.boot.security.saml.metadata;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.saml2.provider.service.registration.IterableRelyingPartyRegistrationRepository;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;
import org.springframework.util.StringUtils;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;

/**
 * Thread-safe, TTL-bounded, resilient {@link IterableRelyingPartyRegistrationRepository} that caches
 * loaded {@link RelyingPartyRegistration} snapshots with lock-free reads, serialized background/on-demand
 * refreshes (avoiding thundering-herd storms), and optional stale-while-error fallback when an IdP
 * metadata endpoint is temporarily unreachable.
 *
 * @author Ulises Bocchio
 */
public class RefreshingRelyingPartyRegistrationRepository implements IterableRelyingPartyRegistrationRepository {

    private static final Logger LOGGER = LoggerFactory.getLogger(RefreshingRelyingPartyRegistrationRepository.class);

    private final Supplier<Iterable<RelyingPartyRegistration>> loader;
    private final Duration refreshInterval;
    private final Duration retryBackoff;
    private final boolean serveStaleOnError;
    private final Clock clock;
    private final ReentrantLock refreshLock = new ReentrantLock();

    private volatile Snapshot snapshot;
    private volatile FailureState lastFailure;

    public RefreshingRelyingPartyRegistrationRepository(
            Supplier<Iterable<RelyingPartyRegistration>> loader,
            Duration refreshInterval) {
        this(loader, refreshInterval, Duration.ofMinutes(1), true, Clock.systemUTC());
    }

    public RefreshingRelyingPartyRegistrationRepository(
            Supplier<Iterable<RelyingPartyRegistration>> loader,
            Duration refreshInterval,
            Duration retryBackoff,
            boolean serveStaleOnError,
            Clock clock) {
        this.loader = Objects.requireNonNull(loader, "loader must not be null");
        this.refreshInterval = Objects.requireNonNull(refreshInterval, "refreshInterval must not be null");
        this.retryBackoff = Objects.requireNonNull(retryBackoff, "retryBackoff must not be null");
        if (refreshInterval.isNegative() || refreshInterval.isZero()) {
            throw new IllegalArgumentException("refreshInterval must be positive");
        }
        if (retryBackoff.isNegative()) {
            throw new IllegalArgumentException("retryBackoff must not be negative");
        }
        this.serveStaleOnError = serveStaleOnError;
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    @Override
    public RelyingPartyRegistration findByRegistrationId(String id) {
        if (!StringUtils.hasText(id)) {
            return null;
        }
        return currentSnapshot().byId.get(id);
    }

    @Override
    public Iterator<RelyingPartyRegistration> iterator() {
        return currentSnapshot().byId.values().iterator();
    }

    /**
     * Force an immediate synchronous refresh of all registrations, bypassing any active retry backoff.
     *
     * @throws RuntimeException if the loader fails and no fallback is permitted
     */
    public void refreshNow() {
        refreshLock.lock();
        try {
            loadAndSwap(false);
        } finally {
            refreshLock.unlock();
        }
    }

    /**
     * Return the timestamp of the last successful metadata load, or {@code null} if never loaded.
     */
    public Instant getLastLoadedAt() {
        Snapshot current = this.snapshot;
        return current != null ? current.loadedAt : null;
    }

    private Snapshot currentSnapshot() {
        Instant now = clock.instant();
        Snapshot current = this.snapshot;
        if (current != null && now.isBefore(current.nextRefreshAt)) {
            return current;
        }
        FailureState failure = this.lastFailure;
        if (failure != null && now.isBefore(failure.retryAfter)) {
            throw failure.exception;
        }

        boolean locked = false;
        try {
            if (current != null && serveStaleOnError) {
                // Fast-path: if another thread is already refreshing and we have a stale snapshot, serve stale
                // immediately rather than piling up request threads behind the metadata HTTP call.
                if (!refreshLock.tryLock()) {
                    return current;
                }
                locked = true;
            } else {
                refreshLock.lock();
                locked = true;
            }

            Instant lockedNow = clock.instant();
            Snapshot latest = this.snapshot;
            if (latest != null && lockedNow.isBefore(latest.nextRefreshAt)) {
                return latest;
            }
            FailureState lockedFailure = this.lastFailure;
            if (lockedFailure != null && lockedNow.isBefore(lockedFailure.retryAfter)) {
                throw lockedFailure.exception;
            }
            return loadAndSwap(serveStaleOnError && latest != null);
        } finally {
            if (locked) {
                refreshLock.unlock();
            }
        }
    }

    private Snapshot loadAndSwap(boolean allowStaleFallback) {
        try {
            Iterable<RelyingPartyRegistration> loaded = loader.get();
            Instant completedAt = clock.instant();
            Map<String, RelyingPartyRegistration> byId = new LinkedHashMap<>();
            if (loaded != null) {
                for (RelyingPartyRegistration registration : loaded) {
                    if (registration != null && StringUtils.hasText(registration.getRegistrationId())) {
                        byId.put(registration.getRegistrationId(), registration);
                    }
                }
            }
            Snapshot updated = new Snapshot(
                    Collections.unmodifiableMap(byId),
                    completedAt,
                    completedAt.plus(refreshInterval)
            );
            this.snapshot = updated;
            this.lastFailure = null;
            return updated;
        } catch (RuntimeException ex) {
            Instant failedAt = clock.instant();
            if (allowStaleFallback && this.snapshot != null) {
                Snapshot stale = this.snapshot;
                LOGGER.warn("Failed to refresh SAML 2.0 relying party metadata; serving stale snapshot loaded at {} (next retry in {}): {}",
                        stale.loadedAt, retryBackoff, ex.getMessage());
                Snapshot extended = new Snapshot(stale.byId, stale.loadedAt, failedAt.plus(retryBackoff));
                this.snapshot = extended;
                this.lastFailure = null;
                return extended;
            }
            if (serveStaleOnError && this.snapshot != null) {
                // Manual refreshNow() failed while stale fallback is enabled: keep serving the last
                // known-good snapshot to regular readers during backoff while rethrowing to caller.
                Snapshot stale = this.snapshot;
                this.snapshot = new Snapshot(stale.byId, stale.loadedAt, failedAt.plus(retryBackoff));
                this.lastFailure = null;
            } else if (!retryBackoff.isZero()) {
                this.lastFailure = new FailureState(ex, failedAt.plus(retryBackoff));
            }
            throw ex;
        }
    }

    private record Snapshot(
            Map<String, RelyingPartyRegistration> byId,
            Instant loadedAt,
            Instant nextRefreshAt) {
    }

    private record FailureState(
            RuntimeException exception,
            Instant retryAfter) {
    }
}
