package com.github.ulisesbocchio.spring.boot.security.saml.metadata;

import org.junit.jupiter.api.Test;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class RefreshingRelyingPartyRegistrationRepositoryTest {

    @Test
    void cachesWithinTtlRefreshesAfterExpiryAndServesStaleOnTransientError() {
        MutableClock clock = new MutableClock(Instant.parse("2026-01-01T00:00:00Z"));
        AtomicInteger attempts = new AtomicInteger();
        AtomicInteger loads = new AtomicInteger();
        AtomicBoolean fail = new AtomicBoolean(false);

        RefreshingRelyingPartyRegistrationRepository repo = new RefreshingRelyingPartyRegistrationRepository(
                () -> {
                    attempts.incrementAndGet();
                    if (fail.get()) {
                        throw new IllegalStateException("IdP 503");
                    }
                    int count = loads.incrementAndGet();
                    return List.of(registration("demo", "https://idp.example.org/v" + count));
                },
                Duration.ofMinutes(10),
                Duration.ofMinutes(1),
                true,
                clock
        );

        // Initial load
        assertThat(repo.findByRegistrationId("demo").getAssertingPartyMetadata().getEntityId())
                .isEqualTo("https://idp.example.org/v1");
        assertThat(loads.get()).isEqualTo(1);

        // Cached within TTL
        clock.advance(Duration.ofMinutes(5));
        assertThat(repo.findByRegistrationId("demo").getAssertingPartyMetadata().getEntityId())
                .isEqualTo("https://idp.example.org/v1");
        assertThat(loads.get()).isEqualTo(1);

        // Refresh after TTL expires
        clock.advance(Duration.ofMinutes(6));
        assertThat(repo.findByRegistrationId("demo").getAssertingPartyMetadata().getEntityId())
                .isEqualTo("https://idp.example.org/v2");
        assertThat(loads.get()).isEqualTo(2);

        // Transient outage serves stale snapshot and backs off retries
        fail.set(true);
        clock.advance(Duration.ofMinutes(11));
        assertThat(repo.findByRegistrationId("demo").getAssertingPartyMetadata().getEntityId())
                .isEqualTo("https://idp.example.org/v2");
        int attemptsAfterFailure = attempts.get();

        // Reads within the 1-minute backoff window must not invoke the loader again
        clock.advance(Duration.ofSeconds(30));
        assertThat(repo.findByRegistrationId("demo").getAssertingPartyMetadata().getEntityId())
                .isEqualTo("https://idp.example.org/v2");
        assertThat(repo.findByRegistrationId("demo").getAssertingPartyMetadata().getEntityId())
                .isEqualTo("https://idp.example.org/v2");
        assertThat(attempts.get()).isEqualTo(attemptsAfterFailure);

        // Recovery after retry backoff expires
        fail.set(false);
        clock.advance(Duration.ofMinutes(1));
        assertThat(repo.findByRegistrationId("demo").getAssertingPartyMetadata().getEntityId())
                .isEqualTo("https://idp.example.org/v3");
        assertThat(loads.get()).isEqualTo(3);

        // Manual refreshNow forces immediate reload
        repo.refreshNow();
        assertThat(loads.get()).isEqualTo(4);

        // Failed manual refreshNow after TTL expiry throws to its caller, while regular reads keep serving stale snapshot during backoff
        clock.advance(Duration.ofMinutes(11));
        fail.set(true);
        assertThatThrownBy(repo::refreshNow)
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("IdP 503");
        int attemptsAfterManualFail = attempts.get();
        assertThat(repo.findByRegistrationId("demo").getAssertingPartyMetadata().getEntityId())
                .isEqualTo("https://idp.example.org/v4");
        assertThat(attempts.get()).isEqualTo(attemptsAfterManualFail);
    }

    @Test
    void appliesBackoffOnInitialLoadFailureAndLetsRefreshNowBypass() {
        MutableClock clock = new MutableClock(Instant.parse("2026-01-01T00:00:00Z"));
        AtomicInteger attempts = new AtomicInteger();
        AtomicBoolean fail = new AtomicBoolean(true);

        RefreshingRelyingPartyRegistrationRepository repo = new RefreshingRelyingPartyRegistrationRepository(
                () -> {
                    attempts.incrementAndGet();
                    // Simulate slow timeout (2 minutes) — backoff must start AFTER failure completes
                    clock.advance(Duration.ofMinutes(2));
                    if (fail.get()) {
                        throw new IllegalStateException("unreachable");
                    }
                    return List.of(registration("demo", "https://idp.example.org/recovered"));
                },
                Duration.ofMinutes(5),
                Duration.ofMinutes(1),
                false,
                clock
        );

        assertThatThrownBy(() -> repo.findByRegistrationId("demo"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("unreachable");
        assertThat(attempts.get()).isEqualTo(1);

        // Within 1m backoff AFTER the 2m timeout, subsequent reads fail fast without calling loader
        clock.advance(Duration.ofSeconds(30));
        assertThatThrownBy(() -> repo.findByRegistrationId("demo"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("unreachable");
        assertThat(attempts.get()).isEqualTo(1);

        // refreshNow bypasses active backoff
        fail.set(false);
        repo.refreshNow();
        assertThat(attempts.get()).isEqualTo(2);
        assertThat(repo.findByRegistrationId("demo").getAssertingPartyMetadata().getEntityId())
                .isEqualTo("https://idp.example.org/recovered");
    }

    @Test
    void avoidsThunderingHerdUnderConcurrentReadsAcrossTtlExpiry() throws Exception {
        MutableClock clock = new MutableClock(Instant.parse("2026-01-01T00:00:00Z"));
        AtomicInteger loads = new AtomicInteger();
        CountDownLatch refreshStarted = new CountDownLatch(1);
        CountDownLatch allowRefreshFinish = new CountDownLatch(1);

        RefreshingRelyingPartyRegistrationRepository repo = new RefreshingRelyingPartyRegistrationRepository(
                () -> {
                    int n = loads.incrementAndGet();
                    if (n == 2) {
                        refreshStarted.countDown();
                        try {
                            allowRefreshFinish.await(5, TimeUnit.SECONDS);
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                    }
                    return List.of(registration("demo", "https://idp.example.org/v" + n));
                },
                Duration.ofMinutes(10),
                Duration.ofMinutes(1),
                true,
                clock
        );

        // Prime cache (v1)
        assertThat(repo.findByRegistrationId("demo").getAssertingPartyMetadata().getEntityId())
                .isEqualTo("https://idp.example.org/v1");

        // Advance past TTL so next read triggers a single refresh
        clock.advance(Duration.ofMinutes(11));

        ExecutorService pool = Executors.newFixedThreadPool(16);
        try {
            Future<RelyingPartyRegistration> refresher = pool.submit(() -> repo.findByRegistrationId("demo"));
            assertThat(refreshStarted.await(5, TimeUnit.SECONDS)).isTrue();

            // 15 concurrent readers arrive while refresh is in flight; they must get stale v1 immediately without piling up
            List<Future<String>> concurrentReaders = new ArrayList<>();
            for (int i = 0; i < 15; i++) {
                concurrentReaders.add(pool.submit(() -> repo.findByRegistrationId("demo")
                        .getAssertingPartyMetadata().getEntityId()));
            }
            for (Future<String> reader : concurrentReaders) {
                assertThat(reader.get(2, TimeUnit.SECONDS)).isEqualTo("https://idp.example.org/v1");
            }

            allowRefreshFinish.countDown();
            assertThat(refresher.get(5, TimeUnit.SECONDS).getAssertingPartyMetadata().getEntityId())
                    .isEqualTo("https://idp.example.org/v2");
            assertThat(loads.get()).isEqualTo(2);
        } finally {
            pool.shutdownNow();
        }
    }

    private static RelyingPartyRegistration registration(String id, String idpEntityId) {
        return RelyingPartyRegistration.withRegistrationId(id)
                .entityId("https://sp.example.org/" + id)
                .assertionConsumerServiceLocation("https://sp.example.org/login/saml2/sso/" + id)
                .assertingPartyMetadata(p -> p
                        .entityId(idpEntityId)
                        .singleSignOnServiceLocation(idpEntityId + "/sso")
                        .wantAuthnRequestsSigned(false))
                .build();
    }

    static final class MutableClock extends Clock {
        private final AtomicReference<Instant> current;

        MutableClock(Instant start) {
            this.current = new AtomicReference<>(start);
        }

        void advance(Duration delta) {
            current.updateAndGet(t -> t.plus(delta));
        }

        @Override
        public ZoneId getZone() {
            return ZoneId.of("UTC");
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return current.get();
        }
    }
}
