package com.github.ulisesbocchio.spring.boot.security.saml.test;

import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * MockMvc helpers for executing genuine end-to-end SP-initiated and IdP-initiated SAML 2.0 SSO
 * flows against {@link InMemorySamlTestIdp} and Spring Security's real SAML 2.0 filter chain.
 *
 * @author Ulises Bocchio
 */
public final class Saml2MockMvcHelper {

    private static final Pattern SAML_REQUEST_INPUT = Pattern.compile(
            "<input[^>]*name=\"SAMLRequest\"[^>]*value=\"([^\"]+)\"");
    private static final Pattern RELAY_STATE_INPUT = Pattern.compile(
            "<input[^>]*name=\"RelayState\"[^>]*value=\"([^\"]+)\"");
    private static final Pattern AUTHN_REQUEST_ID = Pattern.compile("\\bID=\"([^\"]+)\"");

    private Saml2MockMvcHelper() {
    }

    /**
     * Initiate SP-initiated SSO via {@code GET /saml2/authenticate?registrationId=<id>} and extract
     * the generated AuthnRequest {@code ID}, {@code RelayState}, and {@link MockHttpSession}.
     */
    public static AuthnRequestCapture initiatePostSso(MockMvc mockMvc, String registrationId) throws Exception {
        MvcResult result = mockMvc.perform(get("/saml2/authenticate").param("registrationId", registrationId))
                .andExpect(status().isOk())
                .andReturn();
        String html = result.getResponse().getContentAsString();
        String encodedRequest = matchGroup(SAML_REQUEST_INPUT, html, "SAMLRequest");
        String relayState = matchOptionalGroup(RELAY_STATE_INPUT, html);
        String xml = new String(Base64.getDecoder().decode(encodedRequest), StandardCharsets.UTF_8);
        String requestId = matchGroup(AUTHN_REQUEST_ID, xml, "AuthnRequest ID");
        MockHttpSession session = (MockHttpSession) result.getRequest().getSession(false);
        return new AuthnRequestCapture(requestId, xml, relayState, session);
    }

    /**
     * POST a signed Base64-encoded {@code SAMLResponse} to the Service Provider ACS endpoint,
     * preserving the {@link MockHttpSession} from {@link #initiatePostSso}.
     */
    public static MvcResult postSamlResponse(
            MockMvc mockMvc,
            String acsPath,
            String base64SamlResponse,
            String relayState,
            MockHttpSession session) throws Exception {
        var builder = post(acsPath).param("SAMLResponse", base64SamlResponse);
        if (relayState != null) {
            builder.param("RelayState", relayState);
        }
        if (session != null) {
            builder.session(session);
        }
        return mockMvc.perform(builder).andReturn();
    }

    private static String matchGroup(Pattern pattern, String input, String label) {
        Matcher matcher = pattern.matcher(input);
        if (!matcher.find()) {
            throw new IllegalStateException("Could not find " + label + " in SAML payload");
        }
        return matcher.group(1);
    }

    private static String matchOptionalGroup(Pattern pattern, String input) {
        Matcher matcher = pattern.matcher(input);
        return matcher.find() ? matcher.group(1) : null;
    }

    /**
     * Captured SP-initiated SAML 2.0 AuthnRequest details and session.
     */
    public record AuthnRequestCapture(
            String requestId,
            String authnRequestXml,
            String relayState,
            MockHttpSession session) {
    }
}
