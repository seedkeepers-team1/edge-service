package com.seedkeepers.edgeservice.user;

import com.seedkeepers.edgeservice.config.SecurityConfig;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.reactive.WebFluxTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ReactiveClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.reactive.server.WebTestClient;
import reactor.core.publisher.Mono;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.csrf;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.mockOidcLogin;

@WebFluxTest(UserController.class)
@Import(SecurityConfig.class)
class SecurityConfigTests {
    @Autowired WebTestClient webClient;
    @MockitoBean ReactiveClientRegistrationRepository clientRegistrationRepository;

    @Test
    void whenLogoutWithCsrfThen302() {
        ClientRegistration registration = logoutRegistration();
        webClient.mutateWith(mockOidcLogin().clientRegistration(registration))
                .mutateWith(csrf()).post().uri("/logout").exchange()
                .expectStatus().isFound();
    }

    @Test
    void whenLogoutWithoutCsrfThen403() {
        webClient.mutateWith(mockOidcLogin()).post().uri("/logout").exchange()
                .expectStatus().isForbidden();
    }

    @Test
    void userRequiresAuthentication() {
        webClient.get().uri("/user").exchange()
                .expectStatus().isUnauthorized();
    }

    @Test
    void issuedCookieAndMatchingHeaderAllowLogout() {
        ClientRegistration registration = logoutRegistration();
        WebTestClient signedIn = webClient.mutateWith(
                mockOidcLogin().clientRegistration(registration));

        var response = signedIn.get().uri("/user").exchange()
                .expectStatus().isOk()
                .expectCookie().exists("XSRF-TOKEN")
                .expectBody().returnResult();
        var cookie = response.getResponseCookies().getFirst("XSRF-TOKEN");
        assertNotNull(cookie);
        String token = cookie.getValue();

        signedIn.post().uri("/logout")
                .cookie("XSRF-TOKEN", token)
                .header("X-XSRF-TOKEN", "mismatched")
                .exchange().expectStatus().isForbidden();
        signedIn.post().uri("/logout")
                .cookie("XSRF-TOKEN", token)
                .header("X-XSRF-TOKEN", token)
                .exchange().expectStatus().isFound()
                .expectHeader().valueMatches(
                        HttpHeaders.LOCATION, "https://example.org/logout.*");
    }

    private ClientRegistration logoutRegistration() {
        ClientRegistration registration = ClientRegistration.withRegistrationId("test")
                .clientId("test-client").clientSecret("test-secret")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
                .scope("openid").authorizationUri("https://example.org/authorize")
                .tokenUri("https://example.org/token").jwkSetUri("https://example.org/jwks")
                .providerConfigurationMetadata(Map.of("end_session_endpoint",
                        "https://example.org/logout"))
                .build();
        when(clientRegistrationRepository.findByRegistrationId("test"))
                .thenReturn(Mono.just(registration));
        return registration;
    }
}
