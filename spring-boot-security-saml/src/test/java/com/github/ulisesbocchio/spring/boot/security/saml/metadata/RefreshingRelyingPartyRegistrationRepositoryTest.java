package com.github.ulisesbocchio.spring.boot.security.saml.metadata;

import org.junit.jupiter.api.Test;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class RefreshingRelyingPartyRegistrationRepositoryTest {

    @Test
    void cachesWithinTtlRefreshesAfterExpiryAndServesStaleOnTransientError() {
        MutableClock clock = new MutableClock(Instant.parse("2026-01-01T00:00:00Z"));
        AtomicInteger loads = new AtomicInteger();
        AtomicBoolean fail = new AtomicBoolean(false);

        RefreshingRelyingPartyRegistrationRepository repo = new RefreshingRelyingPartyRegistrationRepository(
                () -> {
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

        // Recovery after retry backoff
        fail.set(false);
        clock.advance(Duration.ofMinutes(2));
        assertThat(repo.findByRegistrationId("demo").getAssertingPartyMetadata().getEntityId())
                .isEqualTo("https://idp.example.org/v3");
        assertThat(loads.get()).isEqualTo(3);

        // Manual refreshNow forces immediate reload
        repo.refreshNow();
        assertThat(loads.get()).isEqualTo(4);
    }

    @Test
    void propagatesInitialLoadFailureWhenNoSnapshotExists() {
        RefreshingRelyingPartyRegistrationRepository repo = new RefreshingRelyingPartyRegistrationRepository(
                () -> {
                    throw new IllegalStateException("unreachable");
                },
                Duration.ofMinutes(5)
        );

        assertThatThrownBy(() -> repo.findByRegistrationId("demo"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("unreachable");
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
