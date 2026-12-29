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
     * Force an immediate synchronous refresh of all registrations.
     *
     * @throws RuntimeException if the loader fails and no fallback is permitted
     */
    public void refreshNow() {
        refreshLock.lock();
        try {
            loadAndSwap(clock.instant(), false);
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
            return loadAndSwap(lockedNow, serveStaleOnError && latest != null);
        } finally {
            if (locked) {
                refreshLock.unlock();
            }
        }
    }

    private Snapshot loadAndSwap(Instant now, boolean allowStaleFallback) {
        try {
            Iterable<RelyingPartyRegistration> loaded = loader.get();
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
                    now,
                    now.plus(refreshInterval)
            );
            this.snapshot = updated;
            return updated;
        } catch (RuntimeException ex) {
            if (allowStaleFallback && this.snapshot != null) {
                Snapshot stale = this.snapshot;
                LOGGER.warn("Failed to refresh SAML 2.0 relying party metadata; serving stale snapshot loaded at {} (next retry in {}): {}",
                        stale.loadedAt, retryBackoff, ex.getMessage());
                Snapshot extended = new Snapshot(stale.byId, stale.loadedAt, now.plus(retryBackoff));
                this.snapshot = extended;
                return extended;
            }
            throw ex;
        }
    }

    private record Snapshot(
            Map<String, RelyingPartyRegistration> byId,
            Instant loadedAt,
            Instant nextRefreshAt) {
    }
}
