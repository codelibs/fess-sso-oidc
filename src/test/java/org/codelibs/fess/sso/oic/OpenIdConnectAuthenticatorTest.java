/*
 * Copyright 2012-2025 CodeLibs Project and the Others.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
 * either express or implied. See the License for the specific language
 * governing permissions and limitations under the License.
 */
package org.codelibs.fess.sso.oic;

import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.core.LogEvent;
import org.codelibs.core.io.FileUtil;
import org.codelibs.core.misc.DynamicProperties;
import org.codelibs.fess.app.web.base.login.ActionResponseCredential;
import org.codelibs.fess.helper.ActivityHelper;
import org.codelibs.fess.unit.LogCapturingAppender;
import org.codelibs.fess.unit.UnitFessTestCase;
import org.codelibs.fess.util.ComponentUtil;
import org.dbflute.utflute.mocklet.MockletHttpServletRequest;
import org.dbflute.optional.OptionalThing;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInfo;
import org.lastaflute.web.login.credential.LoginCredential;

import com.google.api.client.auth.oauth2.TokenResponse;
import com.google.api.client.json.JsonParser;
import com.sun.net.httpserver.HttpServer;

import jakarta.servlet.http.HttpServletRequest;

/**
 * Unit tests for {@link OpenIdConnectAuthenticator}.
 * Tests JWT parsing, Base64 decoding, and configuration handling.
 */
public class OpenIdConnectAuthenticatorTest extends UnitFessTestCase {

    private OpenIdConnectAuthenticator authenticator;
    private DynamicProperties systemProperties;
    /** The LOGIN_FAILURE records written during the test. */
    private int loginFailures;

    @Override
    protected void setUp(TestInfo testInfo) throws Exception {
        super.setUp(testInfo);
        authenticator = new OpenIdConnectAuthenticator();
        final File propFile = File.createTempFile("oic_test", ".properties");
        propFile.deleteOnExit();
        FileUtil.writeBytes(propFile.getAbsolutePath(), "".getBytes("UTF-8"));
        systemProperties = new DynamicProperties(propFile);
        ComponentUtil.register(systemProperties, "systemProperties");
        ComponentUtil.register(new ActivityHelper() {
            @Override
            public void loginFailure(final OptionalThing<LoginCredential> credential) {
                assertFalse(credential.isPresent());
                loginFailures++;
            }
        }, "activityHelper");
    }

    @Test
    public void test_decodeBase64_null() {
        assertNull(authenticator.decodeBase64(null));
    }

    @Test
    public void test_decodeBase64_standard() {
        // "Hello" encoded in standard Base64
        final byte[] result = authenticator.decodeBase64("SGVsbG8=");
        assertEquals("Hello", new String(result));
    }

    @Test
    public void test_decodeBase64_urlSafe() {
        // Base64 URL encoding (uses - and _ instead of + and /)
        final byte[] result = authenticator.decodeBase64("SGVsbG9Xb3JsZA");
        assertEquals("HelloWorld", new String(result));
    }

    @Test
    public void test_decodeBase64_withPadding() {
        // Standard Base64 with padding
        final byte[] result = authenticator.decodeBase64("dGVzdA==");
        assertEquals("test", new String(result));
    }

    @Test
    public void test_parseJwtClaim_simpleValues() throws IOException {
        final String jwtClaim = "{\"sub\":\"user123\",\"name\":\"John Doe\",\"email\":\"john@example.com\"}";
        final Map<String, Object> attributes = new HashMap<>();

        authenticator.parseJwtClaim(jwtClaim, attributes);

        assertEquals("user123", attributes.get("sub"));
        assertEquals("John Doe", attributes.get("name"));
        assertEquals("john@example.com", attributes.get("email"));
    }

    @Test
    public void test_parseJwtClaim_numericValues() throws IOException {
        final String jwtClaim = "{\"iat\":1609459200,\"exp\":1609462800,\"nbf\":1609459200}";
        final Map<String, Object> attributes = new HashMap<>();

        authenticator.parseJwtClaim(jwtClaim, attributes);

        assertEquals(1609459200L, attributes.get("iat"));
        assertEquals(1609462800L, attributes.get("exp"));
        assertEquals(1609459200L, attributes.get("nbf"));
    }

    @Test
    public void test_parseJwtClaim_booleanValues() throws IOException {
        final String jwtClaim = "{\"email_verified\":true,\"active\":false}";
        final Map<String, Object> attributes = new HashMap<>();

        authenticator.parseJwtClaim(jwtClaim, attributes);

        assertEquals(true, attributes.get("email_verified"));
        assertEquals(false, attributes.get("active"));
    }

    @Test
    public void test_parseJwtClaim_nullValue() throws IOException {
        final String jwtClaim = "{\"optional_claim\":null}";
        final Map<String, Object> attributes = new HashMap<>();

        authenticator.parseJwtClaim(jwtClaim, attributes);

        assertTrue(attributes.containsKey("optional_claim"));
        assertNull(attributes.get("optional_claim"));
    }

    @Test
    public void test_parseJwtClaim_arrayValues() throws IOException {
        final String jwtClaim = "{\"roles\":[\"admin\",\"user\"],\"groups\":[\"group1\",\"group2\"]}";
        final Map<String, Object> attributes = new HashMap<>();

        authenticator.parseJwtClaim(jwtClaim, attributes);

        assertTrue(attributes.get("roles") instanceof List);
        @SuppressWarnings("unchecked")
        final List<Object> roles = (List<Object>) attributes.get("roles");
        assertEquals(2, roles.size());
        assertEquals("admin", roles.get(0));
        assertEquals("user", roles.get(1));
    }

    @Test
    public void test_parseJwtClaim_nestedObject() throws IOException {
        final String jwtClaim = "{\"address\":{\"street\":\"123 Main St\",\"city\":\"Springfield\"}}";
        final Map<String, Object> attributes = new HashMap<>();

        authenticator.parseJwtClaim(jwtClaim, attributes);

        assertTrue(attributes.get("address") instanceof Map);
        @SuppressWarnings("unchecked")
        final Map<String, Object> address = (Map<String, Object>) attributes.get("address");
        assertEquals("123 Main St", address.get("street"));
        assertEquals("Springfield", address.get("city"));
    }

    @Test
    public void test_parseJwtClaim_floatValue() throws IOException {
        final String jwtClaim = "{\"score\":95.5}";
        final Map<String, Object> attributes = new HashMap<>();

        authenticator.parseJwtClaim(jwtClaim, attributes);

        assertEquals(95.5, attributes.get("score"));
    }

    @Test
    public void test_parseJwtClaim_emptyObject() throws IOException {
        final String jwtClaim = "{}";
        final Map<String, Object> attributes = new HashMap<>();

        authenticator.parseJwtClaim(jwtClaim, attributes);

        assertTrue(attributes.isEmpty());
    }

    @Test
    public void test_parseJwtClaim_complexStructure() throws IOException {
        final String jwtClaim = "{\"user\":{\"id\":123,\"roles\":[\"admin\",\"user\"],\"permissions\":{\"read\":true,\"write\":false}}}";
        final Map<String, Object> attributes = new HashMap<>();

        authenticator.parseJwtClaim(jwtClaim, attributes);

        assertTrue(attributes.containsKey("user"));
        @SuppressWarnings("unchecked")
        final Map<String, Object> user = (Map<String, Object>) attributes.get("user");
        assertEquals(123L, user.get("id"));

        @SuppressWarnings("unchecked")
        final List<Object> userRoles = (List<Object>) user.get("roles");
        assertEquals(2, userRoles.size());

        @SuppressWarnings("unchecked")
        final Map<String, Object> permissions = (Map<String, Object>) user.get("permissions");
        assertEquals(true, permissions.get("read"));
        assertEquals(false, permissions.get("write"));
    }

    @Test
    public void test_getOicAuthServerUrl_default() {
        final String url = authenticator.getOicAuthServerUrl();
        assertEquals("https://accounts.google.com/o/oauth2/auth", url);
    }

    @Test
    public void test_getOicTokenServerUrl_default() {
        final String url = authenticator.getOicTokenServerUrl();
        assertEquals("https://accounts.google.com/o/oauth2/token", url);
    }

    @Test
    public void test_getOicClientId_default() {
        final String clientId = authenticator.getOicClientId();
        assertEquals("", clientId);
    }

    @Test
    public void test_getOicClientSecret_default() {
        final String secret = authenticator.getOicClientSecret();
        assertEquals("", secret);
    }

    @Test
    public void test_getOicScope_default() {
        final String scope = authenticator.getOicScope();
        assertEquals("", scope);
    }

    @Test
    public void test_buildDefaultRedirectUrl_noBaseUrl() {
        final String url = authenticator.buildDefaultRedirectUrl();
        assertEquals("http://localhost:8080/sso/", url);
    }

    @Test
    public void test_logout_returnsNull() {
        assertNull(authenticator.logout(null));
    }

    @Test
    public void test_getResponse_returnsNull() {
        assertNull(authenticator.getResponse(null));
    }

    @Test
    public void test_getLoginCredential_withRequest() {
        // With a request context, should return ActionResponseCredential for OAuth redirect
        final var credential = authenticator.getLoginCredential();
        assertNotNull(credential);
        assertTrue(credential instanceof ActionResponseCredential);
    }

    @Test
    public void test_getAuthUrl_issuesAnUnguessableState() {
        // The state is the only thing standing between a login and a forged callback
        // (RFC 6749 section 10.12), and org.codelibs.core.net.UuidUtil -- which getAuthUrl used
        // to call -- is hex(localIP) + hex(identityHashCode(RANDOM)) +
        // hex((int) (currentTimeMillis() >> 32)) + hex(SecureRandom.nextInt()): the first 16 hex
        // characters never change within a JVM and the timestamp word moves every ~49.7 days, so
        // under 32 bits actually varied per call.
        final Set<String> states = new HashSet<>();
        final Set<String> prefixes = new HashSet<>();
        for (int i = 0; i < 200; i++) {
            final HttpServletRequest request = getMockRequest();
            authenticator.getAuthUrl(request);
            // getAuthUrl stashes the same value it puts in the URL, and getLoginCredential only
            // ever compares the two with equals(), so nothing depends on its length or format.
            final String state = (String) request.getSession().getAttribute(OpenIdConnectAuthenticator.OIC_STATE);
            assertNotNull(state, "no state was stored in the session");
            states.add(state);
            prefixes.add(state.replace("-", "").substring(0, 16));
        }

        assertEquals(200, states.size());
        // The whole point: a fixed leading half is what UuidUtil produced.
        assertTrue("distinct prefixes: " + prefixes.size(), prefixes.size() > 190);
    }

    @Test
    public void test_parseJwtClaim_nestedArray() throws IOException {
        final String jwtClaim = "{\"matrix\":[[1,2],[3,4]]}";
        final Map<String, Object> attributes = new HashMap<>();

        authenticator.parseJwtClaim(jwtClaim, attributes);

        assertTrue(attributes.get("matrix") instanceof List);
        @SuppressWarnings("unchecked")
        final List<Object> matrix = (List<Object>) attributes.get("matrix");
        assertEquals(2, matrix.size());

        @SuppressWarnings("unchecked")
        final List<Object> row1 = (List<Object>) matrix.get(0);
        assertEquals(1L, row1.get(0));
        assertEquals(2L, row1.get(1));
    }

    @Test
    public void test_parseJwtClaim_mixedArray() throws IOException {
        final String jwtClaim = "{\"mixed\":[\"string\",123,true,null]}";
        final Map<String, Object> attributes = new HashMap<>();

        authenticator.parseJwtClaim(jwtClaim, attributes);

        @SuppressWarnings("unchecked")
        final List<Object> mixed = (List<Object>) attributes.get("mixed");
        assertEquals(4, mixed.size());
        assertEquals("string", mixed.get(0));
        assertEquals(123L, mixed.get(1));
        assertEquals(true, mixed.get(2));
        assertNull(mixed.get(3));
    }

    @Test
    public void test_parseJwtClaim_standardOidcClaims() throws IOException {
        final String jwtClaim = "{" + "\"iss\":\"https://issuer.example.com\"," + "\"sub\":\"user@example.com\","
                + "\"aud\":\"client-123\"," + "\"exp\":1700000000," + "\"iat\":1699999900," + "\"nonce\":\"abc123\","
                + "\"at_hash\":\"hashvalue\"," + "\"c_hash\":\"codehash\"" + "}";
        final Map<String, Object> attributes = new HashMap<>();

        authenticator.parseJwtClaim(jwtClaim, attributes);

        assertEquals("https://issuer.example.com", attributes.get("iss"));
        assertEquals("user@example.com", attributes.get("sub"));
        assertEquals("client-123", attributes.get("aud"));
        assertEquals(1700000000L, attributes.get("exp"));
        assertEquals(1699999900L, attributes.get("iat"));
        assertEquals("abc123", attributes.get("nonce"));
        assertEquals("hashvalue", attributes.get("at_hash"));
        assertEquals("codehash", attributes.get("c_hash"));
    }

    // ===================================================================================
    //                                                        Callback failure handling
    //                                                        =========================

    private static String segment(final String json) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }

    /** The client id every authenticator built by {@link #authenticatorReturning} is configured with. */
    private static final String CLIENT_ID = "test-client";

    /** 2100-01-01 in seconds since the epoch: a token that is not expired by the time anyone runs this. */
    private static final long FAR_FUTURE_EXP = 4102444800L;

    /** The nonce the authenticators below are told this login's authentication request carried. */
    private static final String NONCE = "the-nonce";

    /** Builds a JWT without adding anything to the claim set: for tests of what a token that lacks a claim does. */
    private static String bareJwtOf(final String claimJson) {
        return segment("{\"alg\":\"RS256\"}") + "." + segment(claimJson) + "." + segment("signature");
    }

    /**
     * Builds a JWT whose claim set is valid for {@link #CLIENT_ID} unless the test says otherwise: {@code aud} and a
     * far-future {@code exp} are put in front of the given claims, and a key the test gives again wins because the
     * parser keeps the last value of a repeated key. Without them every token below would be refused for the missing
     * audience, and the tests of the email claim and of the debug log would pass without testing what they are named for.
     */
    private static String jwtOf(final String claimJson) {
        final String rest = claimJson.trim().substring(1).trim();
        final String defaults = "{\"aud\":\"" + CLIENT_ID + "\",\"exp\":" + FAR_FUTURE_EXP + ",\"nonce\":\"" + NONCE + "\"";
        return bareJwtOf(defaults + ("}".equals(rest) ? "}" : "," + rest));
    }

    private static TokenResponse tokenResponseWith(final Object idToken) {
        final TokenResponse tr = new TokenResponse();
        tr.setAccessToken("access-token");
        tr.setTokenType("Bearer");
        tr.setExpiresInSeconds(300L);
        if (idToken != null) {
            tr.set("id_token", idToken);
        }
        return tr;
    }

    private OpenIdConnectAuthenticator authenticatorReturning(final TokenResponse tr) {
        return authenticatorReturning(tr, "");
    }

    private OpenIdConnectAuthenticator authenticatorReturning(final TokenResponse tr, final String issuer) {
        return new OpenIdConnectAuthenticator() {
            @Override
            protected TokenResponse getTokenUrl(final String code, final String codeVerifier) {
                return tr;
            }

            @Override
            protected String getOicClientId() {
                return CLIENT_ID;
            }

            @Override
            protected String getOicIssuer() {
                return issuer;
            }
        };
    }

    private LoginCredential callbackWith(final Object idToken) {
        return authenticatorReturning(tokenResponseWith(idToken)).processCallback(getMockRequest(), "the-code", NONCE, null);
    }

    @Test
    public void test_processCallback_acceptsAWellFormedIdToken() {
        final LoginCredential credential = callbackWith(jwtOf("{\"email\":\"user@example.com\"}"));
        assertNotNull(credential);
        assertEquals("{user@example.com}", credential.toString());
    }

    @Test
    public void test_processCallback_withoutIdToken() {
        // A token response that carries no id_token used to reach ((String) null).split and throw.
        assertNull(callbackWith(null));
    }

    @Test
    public void test_processCallback_withNonStringIdToken() {
        assertNull(callbackWith(Long.valueOf(42)));
    }

    @Test
    public void test_processCallback_withBlankIdToken() {
        assertNull(callbackWith(""));
    }

    @Test
    public void test_processCallback_withTwoSegmentIdToken() {
        // jwt[2] used to throw ArrayIndexOutOfBoundsException, which no caller catches.
        assertNull(callbackWith("header.claim"));
    }

    @Test
    public void test_processCallback_withFourSegmentIdToken() {
        // A JWE compact serialisation has five segments and is not a signed JWT either.
        assertNull(callbackWith("a.b.c.d"));
    }

    @Test
    public void test_processCallback_withUndecodableSegment() {
        // decodeBase64 throws IllegalArgumentException, which only the IOException catch used to cover.
        assertNull(callbackWith("aGVhZGVy.!!!not-base64!!!.c2ln"));
    }

    @Test
    public void test_processCallback_withNonJsonClaim() {
        assertNull(callbackWith(segment("{\"alg\":\"RS256\"}") + "." + segment("not json at all") + "." + segment("s")));
    }

    @Test
    public void test_processCallback_withoutEmailClaim() {
        // The email claim is the user id. A credential without one logs in as a null-named user and
        // then fails on every later request, so it must not become a session at all.
        assertNull(callbackWith(jwtOf("{\"sub\":\"1234\",\"groups\":[\"dev\"]}")));
    }

    @Test
    public void test_processCallback_withBlankEmailClaim() {
        assertNull(callbackWith(jwtOf("{\"email\":\"\"}")));
    }

    @Test
    public void test_getLoginCredential_withProviderErrorResponse() {
        // error=access_denied with the state we issued means the provider refused this login. Starting
        // another authorization request would loop against a provider that keeps refusing, and would
        // override the user's own refusal against one that does not.
        final MockletHttpServletRequest request = getMockRequest();
        request.getSession().setAttribute(OpenIdConnectAuthenticator.OIC_STATE, "the-state");
        request.setParameter("state", "the-state");
        request.setParameter("error", "access_denied");
        request.setParameter("error_description", "The user declined");

        assertNull(authenticator.getLoginCredential());
        assertNull(request.getSession().getAttribute(OpenIdConnectAuthenticator.OIC_STATE));
    }

    @Test
    public void test_getLoginCredential_withErrorForAnotherState() {
        // A state that is not the one in the session is not this login's error response, so the
        // existing behaviour -- start a fresh authorization request -- is kept.
        final MockletHttpServletRequest request = getMockRequest();
        request.getSession().setAttribute(OpenIdConnectAuthenticator.OIC_STATE, "the-state");
        request.setParameter("state", "a-different-state");
        request.setParameter("error", "access_denied");

        final LoginCredential credential = authenticator.getLoginCredential();
        assertNotNull(credential);
        assertTrue(credential instanceof ActionResponseCredential);
    }

    @Test
    public void test_getLoginCredential_aCodeWithAnotherStateIsRecordedAsFailedLogin() {
        // The refused callback still gets a fresh authorization request, and the audit log gets the one
        // LOGIN_FAILURE record that the other refusals get through the caller.
        final MockletHttpServletRequest request = getMockRequest();
        request.getSession().setAttribute(OpenIdConnectAuthenticator.OIC_STATE, "the-state");
        request.setParameter("state", "a-different-state");
        request.setParameter("code", "the-code");

        assertTrue(authenticator.getLoginCredential() instanceof ActionResponseCredential);
        assertEquals(1, loginFailures);
    }

    @Test
    public void test_getLoginCredential_withoutACodeNothingIsRecordedAsFailedLogin() {
        // A second visit to /sso/ before the callback, a bare callback and an error for another state carry
        // no code, so no login was refused.
        final MockletHttpServletRequest request = getMockRequest();
        request.getSession().setAttribute(OpenIdConnectAuthenticator.OIC_STATE, "the-state");
        assertTrue(authenticator.getLoginCredential() instanceof ActionResponseCredential);

        request.getSession().setAttribute(OpenIdConnectAuthenticator.OIC_STATE, "the-state");
        request.setParameter("state", "a-different-state");
        request.setParameter("error", "access_denied");
        assertTrue(authenticator.getLoginCredential() instanceof ActionResponseCredential);
        assertEquals(0, loginFailures);
    }

    @Test
    public void test_getLoginCredential_aCodeWithoutASessionStateIsNotRecordedAsFailedLogin() {
        // No state in the session is an expired or a new session: it restarts the login, as before.
        final MockletHttpServletRequest request = getMockRequest();
        request.setParameter("state", "a-different-state");
        request.setParameter("code", "the-code");

        assertTrue(authenticator.getLoginCredential() instanceof ActionResponseCredential);
        assertEquals(0, loginFailures);
    }

    @Test
    public void test_getLoginCredential_withoutCodeOrError() {
        // A bare callback with a matching state and neither parameter still restarts the flow.
        final MockletHttpServletRequest request = getMockRequest();
        request.getSession().setAttribute(OpenIdConnectAuthenticator.OIC_STATE, "the-state");
        request.setParameter("state", "the-state");

        final LoginCredential credential = authenticator.getLoginCredential();
        assertNotNull(credential);
        assertTrue(credential instanceof ActionResponseCredential);
    }

    // ===================================================================================
    //                                                        Caller-supplied values in the log
    //                                                        =================================

    private static final String FORGED_LINE = "2000-01-01 00:00:00,000 [forged] ERROR org.codelibs.fess.Forged";

    /** Returns every message this class logged while the callback below ran, one string per event. */
    private List<String> loggedWhileHandling(final String state, final String code, final String error, final String errorDescription) {
        final MockletHttpServletRequest request = getMockRequest();
        request.getSession().setAttribute(OpenIdConnectAuthenticator.OIC_STATE, "the-state");
        request.setParameter("state", state);
        if (code != null) {
            request.setParameter("code", code);
        }
        if (error != null) {
            request.setParameter("error", error);
        }
        if (errorDescription != null) {
            request.setParameter("error_description", errorDescription);
        }
        final LogCapturingAppender appender = LogCapturingAppender.attach(OpenIdConnectAuthenticator.class.getName(), Level.DEBUG);
        try {
            authenticator.getLoginCredential();
        } finally {
            appender.detach();
        }
        final List<String> messages = new ArrayList<>();
        for (final LogEvent event : appender.events()) {
            messages.add(event.getMessage().getFormattedMessage());
        }
        return messages;
    }

    private void assertSingleLine(final List<String> messages) {
        for (final String message : messages) {
            assertFalse(message.matches("(?s).*[\\p{Cc}\\p{Cf}\\u2028\\u2029].*"), "a line break reached the log: " + message);
        }
    }

    @Test
    public void test_getLoginCredential_providerErrorCannotStartALogLine() {
        // The callback is anonymous: anyone with a session of their own can send a state that matches it
        // together with an error, and the error text goes to the log at warn, which is on by default.
        final List<String> messages = loggedWhileHandling("the-state", null, "access_denied\n" + FORGED_LINE,
                "declined\r\n" + FORGED_LINE + "\u2028" + FORGED_LINE);

        assertSingleLine(messages);
        final String warn = String.join("\n", messages);
        assertTrue(warn.contains("error=access_denied?" + FORGED_LINE), "the error was not logged");
        assertTrue(warn.contains("error_description=declined??" + FORGED_LINE), "the error description was not logged");
    }

    @Test
    public void test_getLoginCredential_callbackCodeAndStateAreNotLogged() {
        // The code is a bearer secret until it is redeemed and the state is the credential of the login
        // until the callback is answered, so the debug line says only that they are there and whether
        // the state matches. A line break in either must not reach the log either.
        final List<String> messages = loggedWhileHandling("the-state\n" + FORGED_LINE, "a-code\n" + FORGED_LINE, null, null);

        assertSingleLine(messages);
        final String all = String.join("\n", messages);
        assertTrue(all.contains("callback: code present=true, state matches the session's=false"), "the callback line is missing: " + all);
        assertFalse(all.contains("a-code"), "the authorization code was logged: " + all);
        assertFalse(all.contains("the-state"), "the state was logged: " + all);
        assertFalse(all.contains(FORGED_LINE), "a value of the request was logged: " + all);
    }

    @Test
    public void test_getLoginCredential_callbackLineReportsPresenceAndMatch() {
        // The control of the test above: the line is there at debug, and it follows the request.
        final List<String> matching = loggedWhileHandling("the-state", "a-code", null, null);
        assertTrue(String.join("\n", matching).contains("callback: code present=true, state matches the session's=true"),
                matching.toString());
    }

    @Test
    public void test_getLoginCredential_callbackLineReportsAMissingCode() {
        final List<String> withoutCode = loggedWhileHandling("the-state", null, null, null);
        assertTrue(String.join("\n", withoutCode).contains("callback: code present=false, state matches the session's=true"),
                withoutCode.toString());
    }

    @Test
    public void test_getLoginCredential_longProviderErrorIsCut() {
        final List<String> messages = loggedWhileHandling("the-state", null, "access_denied", "x".repeat(10_000));

        final String warn = String.join("\n", messages);
        assertTrue(warn.length() < 1000, "a 10000 character error description was logged in full");
        assertTrue(warn.contains("x".repeat(OpenIdConnectAuthenticator.MAX_LOGGED_LENGTH) + "..."), "the cut is not marked");
    }

    @Test
    public void test_sanitizeForLog() {
        assertNull(OpenIdConnectAuthenticator.sanitizeForLog(null));
        assertEquals("", OpenIdConnectAuthenticator.sanitizeForLog(""));
        assertEquals("access_denied", OpenIdConnectAuthenticator.sanitizeForLog("access_denied"));
        assertEquals("a?b?c?d?e?f", OpenIdConnectAuthenticator.sanitizeForLog("a\nb\rc\u0085d\u2028e\u2029f"));
        assertEquals("\u65e5\u672c\u8a9e", OpenIdConnectAuthenticator.sanitizeForLog("\u65e5\u672c\u8a9e"));
        // \p{Cntrl} would be ASCII-only, so the C1 controls have to be covered as well
        assertEquals("a?b?c", OpenIdConnectAuthenticator.sanitizeForLog("a\u009bb\u0080c"));
        // a format character makes the line read differently from what it is: U+202E reverses the text after
        // it, and a tag character is invisible and outside the BMP, so it has to be replaced whole
        assertEquals("alice?moc.elpmaxe", OpenIdConnectAuthenticator.sanitizeForLog("alice\u202Emoc.elpmaxe"));
        assertEquals("alice?@example.com", OpenIdConnectAuthenticator.sanitizeForLog("alice\uDB40\uDC41@example.com"));
        assertEquals("a?b?c", OpenIdConnectAuthenticator.sanitizeForLog("a\u200Bb\uFEFFc"));
        // letters, combining marks and the no-break space are kept
        assertEquals("jose\u0301 a\u00a0b", OpenIdConnectAuthenticator.sanitizeForLog("jose\u0301 a\u00a0b"));
    }

    // ===================================================================================
    //                                                            Debug log confidentiality
    //                                                            =========================

    private static String segment(final byte[] raw) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
    }

    /**
     * Drives processCallback with a token response the test controls and returns everything this
     * class logged while doing it.
     */
    private String debugOutputOfCallback(final TokenResponse tr) {
        final LogCapturingAppender appender = LogCapturingAppender.attach(OpenIdConnectAuthenticator.class.getName(), Level.DEBUG);
        try {
            authenticatorReturning(tr).processCallback(getMockRequest(), "the-code", NONCE, null);
        } finally {
            appender.detach();
        }
        final StringBuilder buf = new StringBuilder();
        for (final LogEvent event : appender.events()) {
            buf.append(event.getMessage().getFormattedMessage()).append('\n');
        }
        return buf.toString();
    }

    private static TokenResponse secretCarryingTokenResponse() {
        final TokenResponse tr = new TokenResponse();
        tr.setAccessToken("ACCESS-TOKEN-MUST-NOT-BE-LOGGED");
        tr.setRefreshToken("REFRESH-TOKEN-MUST-NOT-BE-LOGGED");
        tr.setTokenType("Bearer");
        tr.setExpiresInSeconds(300L);
        // A signature is raw bytes; these are not valid UTF-8 text.
        final byte[] signature = { 0x00, 0x01, (byte) 0xC3, (byte) 0x28, (byte) 0xA0, (byte) 0xA1, 0x07 };
        // The claim set is valid for the client, so the whole callback runs and not only the part before the claim checks.
        final String claims = "{\"aud\":\"" + CLIENT_ID + "\",\"exp\":" + FAR_FUTURE_EXP + ",\"email\":\"user@example.com\"}";
        tr.set("id_token", segment("{\"alg\":\"RS256\"}") + "." + segment(claims) + "." + segment(signature));
        return tr;
    }

    @Test
    public void test_processCallback_doesNotLogTheAccessOrRefreshToken() {
        // The documentation tells administrators to raise this logger to debug when a login
        // misbehaves, so anything it prints reaches log files, issue reports and log collectors.
        final String output = debugOutputOfCallback(secretCarryingTokenResponse());

        assertFalse(output.contains("ACCESS-TOKEN-MUST-NOT-BE-LOGGED"), "the access token was logged");
        assertFalse(output.contains("REFRESH-TOKEN-MUST-NOT-BE-LOGGED"), "the refresh token was logged");
        // What is actually needed to diagnose a login is still there.
        assertTrue(output.contains("user@example.com"), "the claim set was not logged");
        assertTrue(output.contains("Bearer"), "the token type was not logged");
    }

    @Test
    public void test_processCallback_doesNotLogRawSignatureBytes() {
        final String output = debugOutputOfCallback(secretCarryingTokenResponse());

        // A single invalid byte in fess.log makes the whole file count as binary, and grep and the
        // rest of the usual log tooling then skip it without saying so.
        assertFalse(output.contains("\u0000"), "a NUL byte reached the log");
        assertFalse(output.contains("\u0007"), "a control byte reached the log");
        assertFalse(output.contains("\ufffd"), "an undecodable byte reached the log");
    }

    // ===================================================================================
    //                                                                   Claim validation
    //                                                                   ================

    private static final long NOW = 1_700_000_000L;

    private static final String ISSUER = "https://idp.example.com/realms/fess";

    private static OpenIdConnectAuthenticator validatorFor(final String clientId, final String issuer) {
        return new OpenIdConnectAuthenticator() {
            @Override
            protected String getOicClientId() {
                return clientId;
            }

            @Override
            protected String getOicIssuer() {
                return issuer;
            }
        };
    }

    /** The claims of a token that is acceptable for {@link #CLIENT_ID} at {@link #NOW}; a test changes the one it is about. */
    private static Map<String, Object> validClaims() {
        final Map<String, Object> claims = new HashMap<>();
        claims.put("aud", CLIENT_ID);
        claims.put("exp", NOW + 3600);
        return claims;
    }

    /** Runs the check with no issuer configured, which is the default. */
    private static void validate(final Map<String, Object> claims) {
        validatorFor(CLIENT_ID, "").validateIdTokenClaims(claims, NOW);
    }

    /** Returns the reason of the rejection, and fails if there was none or if it was not an IllegalArgumentException. */
    private static String rejectionOf(final OpenIdConnectAuthenticator authenticator, final Map<String, Object> claims) {
        return Assertions.assertThrows(IllegalArgumentException.class, () -> authenticator.validateIdTokenClaims(claims, NOW)).getMessage();
    }

    private static String rejectionOf(final Map<String, Object> claims) {
        return rejectionOf(validatorFor(CLIENT_ID, ""), claims);
    }

    @Test
    public void test_validateIdTokenClaims_audienceAsString() {
        validate(validClaims());
    }

    @Test
    public void test_validateIdTokenClaims_audienceAsArrayContainingTheClient() {
        final Map<String, Object> claims = validClaims();
        claims.put("aud", Arrays.asList("another-client", CLIENT_ID));
        claims.put("azp", CLIENT_ID);
        validate(claims);
    }

    @Test
    public void test_validateIdTokenClaims_missingAudience() {
        final Map<String, Object> claims = validClaims();
        claims.remove("aud");
        assertTrue(rejectionOf(claims).contains("not issued for this client"), "the reason names the audience");
    }

    @Test
    public void test_validateIdTokenClaims_emptyAudienceArray() {
        final Map<String, Object> claims = validClaims();
        claims.put("aud", new ArrayList<>());
        rejectionOf(claims);
    }

    @Test
    public void test_validateIdTokenClaims_audienceOfAnotherClient() {
        final Map<String, Object> claims = validClaims();
        claims.put("aud", "another-client");
        final String reason = rejectionOf(claims);
        assertTrue(reason.contains("aud=another-client"), "the reason prints the audience: " + reason);
        assertTrue(reason.contains("oic.client.id=" + CLIENT_ID), "the reason prints the expected client id: " + reason);
    }

    @Test
    public void test_validateIdTokenClaims_audienceArrayWithoutTheClient() {
        final Map<String, Object> claims = validClaims();
        claims.put("aud", Arrays.asList("a", "b"));
        claims.put("azp", "a");
        rejectionOf(claims);
    }

    @Test
    public void test_validateIdTokenClaims_audienceOfAnotherType() {
        // A claim set is whatever the provider sent: none of these may end in a ClassCastException.
        final List<Object> unusable = new ArrayList<>();
        unusable.add(42L);
        unusable.add(true);
        unusable.add(new HashMap<String, Object>());
        unusable.add(null);
        unusable.add(Arrays.asList(CLIENT_ID));
        for (final Object aud : Arrays.asList(Long.valueOf(42), Boolean.TRUE, new HashMap<String, Object>(), unusable)) {
            final Map<String, Object> claims = validClaims();
            claims.put("aud", aud);
            rejectionOf(claims);
        }
        final Map<String, Object> claims = validClaims();
        claims.put("aud", null);
        rejectionOf(claims);
    }

    @Test
    public void test_validateIdTokenClaims_blankClientIdRefusesEveryToken() {
        // Fail closed: an unset oic.client.id must not turn into "any audience will do".
        for (final String clientId : new String[] { "", "   " }) {
            final Map<String, Object> claims = validClaims();
            claims.put("aud", clientId);
            final String reason = rejectionOf(validatorFor(clientId, ""), claims);
            assertTrue(reason.contains("oic.client.id is not set"), "the reason names the setting: " + reason);
        }
    }

    @Test
    public void test_validateIdTokenClaims_severalAudiencesWithAzp() {
        final Map<String, Object> claims = validClaims();
        claims.put("aud", Arrays.asList(CLIENT_ID, "resource-server"));
        claims.put("azp", CLIENT_ID);
        validate(claims);
    }

    @Test
    public void test_validateIdTokenClaims_severalAudiencesWithoutAzp() {
        final Map<String, Object> claims = validClaims();
        claims.put("aud", Arrays.asList(CLIENT_ID, "resource-server"));
        final String reason = rejectionOf(claims);
        assertTrue(reason.contains("azp"), "the reason names azp: " + reason);
    }

    @Test
    public void test_validateIdTokenClaims_azpOfAnotherClient() {
        final Map<String, Object> claims = validClaims();
        claims.put("azp", "another-client");
        final String reason = rejectionOf(claims);
        assertTrue(reason.contains("azp=another-client"), "the reason prints azp: " + reason);
    }

    @Test
    public void test_validateIdTokenClaims_azpOfTheClientWithOneAudience() {
        final Map<String, Object> claims = validClaims();
        claims.put("azp", CLIENT_ID);
        validate(claims);
    }

    @Test
    public void test_validateIdTokenClaims_azpThatIsNotAString() {
        final Map<String, Object> claims = validClaims();
        claims.put("azp", Long.valueOf(7));
        rejectionOf(claims);
    }

    @Test
    public void test_validateIdTokenClaims_missingExpiry() {
        final Map<String, Object> claims = validClaims();
        claims.remove("exp");
        assertTrue(rejectionOf(claims).contains("exp"), "the reason names exp");
        claims.put("exp", null);
        rejectionOf(claims);
    }

    @Test
    public void test_validateIdTokenClaims_expiryThatIsNotANumber() {
        final Map<String, Object> claims = validClaims();
        claims.put("exp", "123");
        rejectionOf(claims);
        claims.put("exp", Boolean.TRUE);
        rejectionOf(claims);
        claims.put("exp", Arrays.asList(NOW + 3600));
        rejectionOf(claims);
    }

    @Test
    public void test_validateIdTokenClaims_expiredWithinTheClockSkew() {
        final Map<String, Object> claims = validClaims();
        claims.put("exp", NOW - (OpenIdConnectAuthenticator.CLOCK_SKEW_SECONDS - 1));
        validate(claims);
    }

    @Test
    public void test_validateIdTokenClaims_expiredAtTheEndOfTheClockSkew() {
        // The boundary is exclusive: now == exp + skew is already refused.
        final Map<String, Object> claims = validClaims();
        claims.put("exp", NOW - OpenIdConnectAuthenticator.CLOCK_SKEW_SECONDS);
        final String reason = rejectionOf(claims);
        assertTrue(reason.contains("exp=" + (NOW - 300)), "the reason prints exp: " + reason);
        assertTrue(reason.contains("now=" + NOW), "the reason prints the current time: " + reason);
        assertTrue(reason.contains("skew=300"), "the reason prints the skew: " + reason);
    }

    @Test
    public void test_validateIdTokenClaims_expiredBeyondTheClockSkew() {
        final Map<String, Object> claims = validClaims();
        claims.put("exp", NOW - (OpenIdConnectAuthenticator.CLOCK_SKEW_SECONDS + 1));
        rejectionOf(claims);
    }

    @Test
    public void test_validateIdTokenClaims_expiryAsDouble() {
        // The JSON parser answers a Double for a number written with a fraction or an exponent.
        final Map<String, Object> claims = validClaims();
        claims.put("exp", NOW + 3600.0);
        validate(claims);
        claims.put("exp", NOW - 301.0);
        rejectionOf(claims);
    }

    @Test
    public void test_validateIdTokenClaims_expiryOfLongMaxValue() {
        // Long.MAX_VALUE + skew wraps around in long arithmetic and would read as already expired.
        final Map<String, Object> claims = validClaims();
        claims.put("exp", Long.MAX_VALUE);
        validate(claims);
    }

    @Test
    public void test_validateIdTokenClaims_noIssuerConfigured() {
        // Without oic.issuer the claim is not checked: a token without one, or with any value, passes.
        validate(validClaims());
        final Map<String, Object> claims = validClaims();
        claims.put("iss", "https://anything.example.com");
        validate(claims);
        claims.put("iss", Long.valueOf(1));
        validate(claims);
    }

    @Test
    public void test_validateIdTokenClaims_issuerEqualToTheConfiguredOne() {
        final Map<String, Object> claims = validClaims();
        claims.put("iss", ISSUER);
        validatorFor(CLIENT_ID, ISSUER).validateIdTokenClaims(claims, NOW);
    }

    @Test
    public void test_validateIdTokenClaims_issuerOfAnotherProvider() {
        final Map<String, Object> claims = validClaims();
        claims.put("iss", "https://other.example.com");
        final String reason = rejectionOf(validatorFor(CLIENT_ID, ISSUER), claims);
        assertTrue(reason.contains("iss=https://other.example.com"), "the reason prints iss: " + reason);
        assertTrue(reason.contains("oic.issuer=" + ISSUER), "the reason prints the configured issuer: " + reason);
    }

    @Test
    public void test_validateIdTokenClaims_missingIssuerWhenConfigured() {
        rejectionOf(validatorFor(CLIENT_ID, ISSUER), validClaims());
    }

    @Test
    public void test_validateIdTokenClaims_issuerThatIsNotAString() {
        final Map<String, Object> claims = validClaims();
        claims.put("iss", Arrays.asList(ISSUER));
        rejectionOf(validatorFor(CLIENT_ID, ISSUER), claims);
    }

    @Test
    public void test_validateIdTokenClaims_issuerIsComparedExactly() {
        // No normalisation: the value is the issuer identifier and the provider's metadata says what it is.
        final Map<String, Object> claims = validClaims();
        claims.put("iss", ISSUER + "/");
        rejectionOf(validatorFor(CLIENT_ID, ISSUER), claims);
        claims.put("iss", ISSUER);
        rejectionOf(validatorFor(CLIENT_ID, ISSUER + "/"), claims);
        claims.put("iss", ISSUER.replace("https://", "http://"));
        rejectionOf(validatorFor(CLIENT_ID, ISSUER), claims);
        claims.put("iss", ISSUER.toUpperCase());
        rejectionOf(validatorFor(CLIENT_ID, ISSUER), claims);
    }

    @Test
    public void test_getOicIssuer() {
        assertEquals("", authenticator.getOicIssuer());
        // The component outlives this test, so the key is set on the one the code reads and removed again.
        final DynamicProperties properties = ComponentUtil.getSystemProperties();
        properties.setProperty(OpenIdConnectAuthenticator.OIC_ISSUER, "  " + ISSUER + " \t");
        try {
            assertEquals(ISSUER, authenticator.getOicIssuer());
        } finally {
            properties.remove(OpenIdConnectAuthenticator.OIC_ISSUER);
        }
        assertEquals("", authenticator.getOicIssuer());
    }

    @Test
    public void test_validateIdTokenClaims_missingIssuerSettingIsLoggedOncePerAuthenticator() {
        final OpenIdConnectAuthenticator first = validatorFor(CLIENT_ID, "");
        final OpenIdConnectAuthenticator second = validatorFor(CLIENT_ID, "");
        final LogCapturingAppender appender = LogCapturingAppender.attach(OpenIdConnectAuthenticator.class.getName(), Level.DEBUG);
        try {
            first.validateIdTokenClaims(validClaims(), NOW);
            first.validateIdTokenClaims(validClaims(), NOW);
            assertEquals(1, appender.warnings().size(), "the second validation logged again");
            second.validateIdTokenClaims(validClaims(), NOW);
            assertEquals(2, appender.warnings().size(), "another authenticator is its own instance");
        } finally {
            appender.detach();
        }
        final String warning = appender.warnings().get(0);
        assertTrue(warning.contains("oic.issuer is not set"), "the setting is not named: " + warning);
        assertTrue(warning.contains("/.well-known/openid-configuration"), "the source of the value is not named: " + warning);
    }

    @Test
    public void test_validateIdTokenClaims_configuredIssuerLogsNothing() {
        final Map<String, Object> claims = validClaims();
        claims.put("iss", ISSUER);
        final LogCapturingAppender appender = LogCapturingAppender.attach(OpenIdConnectAuthenticator.class.getName(), Level.DEBUG);
        try {
            validatorFor(CLIENT_ID, ISSUER).validateIdTokenClaims(claims, NOW);
        } finally {
            appender.detach();
        }
        assertTrue(appender.warnings().isEmpty(), "a warning was logged: " + appender.warnings());
    }

    // ===================================================================================
    //                                                          Token endpoint transport
    //                                                          ========================

    private static final String ENDPOINT_REFUSAL =
            "oic.token.server.url must be https (http is accepted only for localhost, 127.x.x.x and ::1)";

    private void assertAccepted(final String... urls) {
        for (final String url : urls) {
            try {
                authenticator.requireSecureTokenEndpoint(url);
            } catch (final IllegalArgumentException e) {
                fail(url + " was refused: " + e.getMessage());
            }
        }
    }

    private void assertRefused(final String... urls) {
        for (final String url : urls) {
            final IllegalArgumentException e =
                    Assertions.assertThrows(IllegalArgumentException.class, () -> authenticator.requireSecureTokenEndpoint(url), url);
            assertEquals(ENDPOINT_REFUSAL, e.getMessage());
        }
    }

    @Test
    public void test_requireSecureTokenEndpoint_https() {
        assertAccepted("https://idp.example.com/token", "HTTPS://IDP.EXAMPLE.COM/token", "https://idp.example.com:8443/realms/x/token",
                "https://accounts.google.com/o/oauth2/token");
    }

    @Test
    public void test_requireSecureTokenEndpoint_httpsWithAHostJavaCannotParseAsOne() {
        // java.net.URI reports no host for a name with an underscore, which is common for container service names.
        assertAccepted("https://idp_internal:8443/token");
    }

    @Test
    public void test_requireSecureTokenEndpoint_surroundingWhitespaceIsIgnored() {
        // As java.net.URL, which the request is built from, ignores it.
        assertAccepted(" https://idp.example.com/token\n", "\thttp://localhost:8180/token ");
    }

    @Test
    public void test_requireSecureTokenEndpoint_httpToAnotherHost() {
        assertRefused("http://example.com/token", "http://idp.example.com:8180/token", "HTTP://IDP.EXAMPLE.COM/token",
                "http://10.0.0.5/token", "http://0.0.0.0:8180/token", "http://192.168.1.10/token");
    }

    @Test
    public void test_requireSecureTokenEndpoint_httpToThisMachine() {
        assertAccepted("http://localhost/token", "http://localhost:8180/token", "http://LOCALHOST:8180/token", "http://127.0.0.1/token",
                "http://127.0.0.1:8180/realms/x/token", "http://127.1.2.3:8180/token", "http://[::1]/token", "http://[::1]:8180/token",
                "HTTP://localhost:8180/token");
    }

    @Test
    public void test_requireSecureTokenEndpoint_lookAlikesOfThisMachine() {
        // Only the literal host counts. Each of these names or ends up at another machine.
        assertRefused("http://localhost@evil.example.com", "http://localhost@evil.example.com/token",
                "http://localhost:8180@evil.example.com/token", "http://127.0.0.1@evil.example.com/token",
                "http://127.0.0.1.evil.example.com", "http://localhost.evil.example.com", "http://evil.example.com/localhost",
                "http://evil.example.com/?u=localhost", "http://evil.example.com#@localhost", "http://127.1", "http://127.0.1",
                "http://127.0.0.256", "http://127.0.0.01", "http://[::2]/token", "http://[::1].evil.example.com/token",
                "http://idp.localhost:8180/token", "http://localhost./token");
    }

    @Test
    public void test_requireSecureTokenEndpoint_notAnAbsoluteHttpUrl() {
        assertRefused(null, "", "   ", "/oauth2/token", "idp.example.com/token", "//idp.example.com/token", "ftp://idp.example.com/token",
                "ftp://localhost/token", "file:///etc/passwd", "javascript:alert(1)", "http://", "http:///token", "https:", "://x");
    }

    @Test
    public void test_requireSecureTokenEndpoint_malformedUrl() {
        assertRefused("http://exa mple.com/token", "https://idp.example.com/to ken", "http://localhost\\@evil.example.com",
                "https://[::1/token");
    }

    @Test
    public void test_requireSecureTokenEndpoint_refusalDoesNotRepeatTheUrl() {
        // The URL may carry a user name and password (https://user:secret@host/), and the message is logged.
        for (final String url : new String[] { "http://user:s3cr3t@idp.example.com/token", "ftp://user:s3cr3t@idp.example.com/token",
                "http://user:s3cr3t@idp.example.com/to ken", "user:s3cr3t@idp.example.com/token" }) {
            final IllegalArgumentException e =
                    Assertions.assertThrows(IllegalArgumentException.class, () -> authenticator.requireSecureTokenEndpoint(url));
            assertFalse(e.getMessage().contains("s3cr3t"), "the message repeats the URL: " + e.getMessage());
            assertFalse(e.getMessage().contains("idp.example.com"), "the message repeats the URL: " + e.getMessage());
            assertNull(e.getCause(), "a cause would carry the parser's message, which repeats the URL");
        }
    }

    private static OpenIdConnectAuthenticator authenticatorWithTokenEndpoint(final String url) {
        return new OpenIdConnectAuthenticator() {
            @Override
            protected String getOicTokenServerUrl() {
                return url;
            }

            @Override
            protected String getOicClientId() {
                return CLIENT_ID;
            }
        };
    }

    @Test
    public void test_getTokenUrl_refusesAPlainHttpEndpointBeforeAnyRequest() {
        // The refusal is an IllegalArgumentException. A request to the host would have ended as an IOException
        // (no such host, connection refused) or as a response, so this proves the check comes first.
        final OpenIdConnectAuthenticator remote = authenticatorWithTokenEndpoint("http://idp.invalid/token");
        Assertions.assertThrows(IllegalArgumentException.class, () -> remote.getTokenUrl("the-code", null));
    }

    @Test
    public void test_processCallback_withAPlainHttpTokenEndpoint() {
        final OpenIdConnectAuthenticator remote = authenticatorWithTokenEndpoint("http://user:s3cr3t@idp.invalid/token");
        final LogCapturingAppender appender = LogCapturingAppender.attach(OpenIdConnectAuthenticator.class.getName(), Level.DEBUG);
        try {
            assertNull(remote.processCallback(getMockRequest(), "the-code", NONCE, null));
        } finally {
            appender.detach();
        }
        final String warnings = String.join("\n", appender.warnings());
        assertTrue(warnings.contains("Failed to process the OpenID Connect callback: " + ENDPOINT_REFUSAL), "no warning: " + warnings);
        assertFalse(warnings.contains("s3cr3t"), "the URL was logged: " + warnings);
    }

    @Test
    public void test_processCallback_overPlainHttpToTheLoopbackAddress() throws IOException {
        // The accepted http endpoint is really reached: a token endpoint on 127.0.0.1, answering as a provider does.
        final String body = "{\"access_token\":\"access-token\",\"token_type\":\"Bearer\",\"expires_in\":300,\"id_token\":\""
                + jwtOf("{\"email\":\"user@example.com\"}") + "\"}";
        final HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
        server.createContext("/token", exchange -> {
            final byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(bytes);
            }
        });
        server.start();
        try {
            final OpenIdConnectAuthenticator local =
                    authenticatorWithTokenEndpoint("http://127.0.0.1:" + server.getAddress().getPort() + "/token");
            final LoginCredential credential = local.processCallback(getMockRequest(), "the-code", NONCE, null);
            assertNotNull(credential);
            assertEquals("{user@example.com}", credential.toString());
        } finally {
            server.stop(0);
        }
    }

    /**
     * Starts a token endpoint on the loopback address that answers every request with 200 and the given body.
     */
    private static HttpServer tokenEndpointAnswering(final String[] body) throws IOException {
        final HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
        server.createContext("/token", exchange -> {
            final byte[] bytes = body[0].getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, bytes.length == 0 ? -1 : bytes.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(bytes);
            }
        });
        server.start();
        return server;
    }

    @Test
    public void test_processCallback_withATokenResponseCutAtAnyPosition() throws IOException {
        // The JSON parser of the HTTP client raises a NullPointerException when the document ends right after a field
        // name or its colon, which is not an IOException and so used to leave the callback as a system error. Every
        // other position already ended as an IOException. What the cut leaves behind is the provider's business, so
        // only the exception type is asserted: a document cut after a complete id_token is still read by the parser.
        final String full = "{\"access_token\":\"access-token\",\"token_type\":\"Bearer\",\"expires_in\":300,\"id_token\":\""
                + jwtOf("{\"email\":\"user@example.com\"}") + "\",\"refresh_token\":\"r\"}";
        final String[] body = new String[1];
        final HttpServer server = tokenEndpointAnswering(body);
        try {
            final OpenIdConnectAuthenticator local =
                    authenticatorWithTokenEndpoint("http://127.0.0.1:" + server.getAddress().getPort() + "/token");
            final List<String> escaped = new ArrayList<>();
            for (int i = 0; i < full.length(); i++) {
                body[0] = full.substring(0, i);
                try {
                    local.processCallback(getMockRequest(), "the-code", NONCE, null);
                } catch (final RuntimeException e) {
                    escaped.add(i + ": " + e);
                }
            }
            assertTrue(escaped.isEmpty(), "escaped from the callback: " + escaped);
        } finally {
            server.stop(0);
        }
    }

    @Test
    public void test_processCallback_withATokenResponseCutAfterAFieldName() throws IOException {
        final String[] body = { "{\"access_token\":" };
        final HttpServer server = tokenEndpointAnswering(body);
        final LogCapturingAppender appender = LogCapturingAppender.attach(OpenIdConnectAuthenticator.class.getName(), Level.DEBUG);
        try {
            final OpenIdConnectAuthenticator local =
                    authenticatorWithTokenEndpoint("http://127.0.0.1:" + server.getAddress().getPort() + "/token");
            assertNull(local.processCallback(getMockRequest(), "the-code", NONCE, null));
        } finally {
            appender.detach();
            server.stop(0);
        }
        assertEquals(1, appender.eventsAt(Level.WARN).size(), "warnings: " + appender.warnings());
        // Not the parser's NullPointerException by name, which would read as a defect of Fess.
        assertEquals("Failed to process the OpenID Connect callback: the token endpoint answered HTTP 200 (Content-Type: application/json)"
                + " with a body that could not be read as a JSON token response", appender.warnings().get(0));
        assertNull(appender.eventsAt(Level.WARN).get(0).getThrown(), "the refusal must not be logged with a stack trace");
    }

    /**
     * Starts a token endpoint on the loopback address that answers every request with the given status and body.
     */
    private static HttpServer tokenEndpointAnswering(final int status, final String contentType, final String body) throws IOException {
        final HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
        server.createContext("/token", exchange -> {
            final byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            if (contentType != null) {
                exchange.getResponseHeaders().add("Content-Type", contentType);
            }
            exchange.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(bytes);
            }
        });
        server.start();
        return server;
    }

    /**
     * Runs a callback against a token endpoint that refuses it, with a token URL that carries a password and a
     * query secret, and a response body that echoes the code. Returns what the class logged, rendered with the
     * stack traces, at every level.
     */
    private List<String> loggedWhenTheTokenEndpointRefuses(final int status, final String contentType, final String body)
            throws IOException {
        final HttpServer server = tokenEndpointAnswering(status, contentType, body);
        final LogCapturingAppender appender = LogCapturingAppender.attach(OpenIdConnectAuthenticator.class.getName(), Level.DEBUG);
        try {
            final OpenIdConnectAuthenticator local = authenticatorWithTokenEndpoint(
                    "http://oicuser:URLPASSWORD@127.0.0.1:" + server.getAddress().getPort() + "/token?api_key=QUERYSECRET");
            assertNull(local.processCallback(getMockRequest(), "CODEMARKER", NONCE, null));
        } finally {
            appender.detach();
            server.stop(0);
        }
        assertEquals(1, appender.eventsAt(Level.WARN).size(), "warnings: " + appender.warnings());
        return appender.renderedEvents();
    }

    private void assertNothingSecretLogged(final List<String> rendered) {
        final String all = String.join("\n", rendered);
        for (final String secret : new String[] { "URLPASSWORD", "QUERYSECRET", "BODYMARKER", "CODEMARKER", "oicuser", "127.0.0.1" }) {
            assertFalse(all.contains(secret), secret + " reached the log: " + all);
        }
    }

    @Test
    public void test_processCallback_oauthErrorFromTheTokenEndpointLogsOnlyTheStatusAndTheErrorCode() throws IOException {
        final List<String> rendered = loggedWhenTheTokenEndpointRefuses(400, "application/json",
                "{\"error\":\"invalid_grant\",\"error_description\":\"BODYMARKER bad code CODEMARKER\\r\\n" + FORGED_LINE + "\"}");
        assertNothingSecretLogged(rendered);
        for (final String message : rendered) {
            assertFalse(message.contains(FORGED_LINE), "the body reached the log: " + message);
        }
        final String warning = rendered.stream().filter(m -> m.startsWith("Failed to process")).findFirst().orElseThrow();
        assertEquals("Failed to process the OpenID Connect callback: the token endpoint answered HTTP 400 Bad Request, error=invalid_grant",
                warning);
        assertSingleLine(rendered);
    }

    @Test
    public void test_processCallback_nonJsonErrorFromTheTokenEndpointLogsOnlyTheStatus() throws IOException {
        final List<String> rendered = loggedWhenTheTokenEndpointRefuses(500, "text/plain",
                "BODYMARKER code=CODEMARKER\r\n\u0085\u2028" + FORGED_LINE + "\n" + "x".repeat(5000));
        assertNothingSecretLogged(rendered);
        assertEquals(1, rendered.size(), "the refusal must not be logged with a stack trace or at another level: " + rendered);
        assertEquals("Failed to process the OpenID Connect callback: the token endpoint answered HTTP 500 Internal Server Error",
                rendered.get(0));
    }

    @Test
    public void test_processCallback_oauthErrorCodeFromTheTokenEndpointCannotStartALogLine() throws IOException {
        final List<String> rendered =
                loggedWhenTheTokenEndpointRefuses(400, "application/json", "{\"error\":\"bad\\r\\n\\u0085\\u2028" + FORGED_LINE + "\"}");
        assertEquals(1, rendered.size(), "rendered: " + rendered);
        assertSingleLine(rendered);
        assertTrue(rendered.get(0).contains("error=bad????"), rendered.get(0));
    }

    @Test
    public void test_processCallback_aTokenAnswerThatCannotBeReadIsDescribed() throws IOException {
        // The parser's own message is advice to a programmer ("Use JsonReader.setStrictness(...)"), is empty for a
        // JSON value that is not an object, and quotes field names of the body, line breaks included.
        final String[][] contentTypeAndBody = { //
                { "text/html", "<!DOCTYPE html><html><body>BODYMARKER</body></html>" }, //
                { "application/json", "\"BODYMARKER\"" }, //
                { "application/json", "[1]" }, //
                { "application/json", "" }, //
                { "application/json", "{\"access_token\":\"BODYMARKER" }, //
                { "application/json", "{\"a\\r\\n" + FORGED_LINE + "\":tru}" } };
        for (final String[] pair : contentTypeAndBody) {
            final List<String> rendered = loggedWhenTheTokenEndpointRefuses(200, pair[0], pair[1]);
            final String warning = rendered.stream().filter(m -> m.startsWith("Failed to process the OpenID")).findFirst().orElseThrow();
            assertTrue(
                    warning.startsWith("Failed to process the OpenID Connect callback: the token endpoint answered HTTP 200 (Content-Type: "
                            + pair[0] + ") with a body that could not be read as a JSON token response"),
                    pair[1] + " -> " + warning);
            assertFalse(warning.contains("BODYMARKER") || warning.contains(FORGED_LINE) || warning.contains("\n"), warning);
        }
    }

    @Test
    public void test_processCallback_anErrorAnswerCutAfterAFieldNameIsRefused() throws IOException {
        final List<String> rendered = loggedWhenTheTokenEndpointRefuses(400, "application/json", "{\"error\":");
        final String warning = rendered.stream().filter(m -> m.startsWith("Failed to process the OpenID")).findFirst().orElseThrow();
        assertEquals("Failed to process the OpenID Connect callback: The error response of the token endpoint is not a complete JSON"
                + " document.", warning);
    }

    @Test
    public void test_processCallback_aTokenAnswerWithoutAContentTypeSaysThereIsNone() throws IOException {
        final List<String> rendered = loggedWhenTheTokenEndpointRefuses(200, null, "[1]");
        final String warning = rendered.stream().filter(m -> m.startsWith("Failed to process the OpenID")).findFirst().orElseThrow();
        assertEquals("Failed to process the OpenID Connect callback: the token endpoint answered HTTP 200 (Content-Type: none)"
                + " with a body that could not be read as a JSON token response", warning);
    }

    @Test
    public void test_processCallback_aTokenAnswerWithoutABodyIsRefused() throws IOException {
        final List<String> rendered = loggedWhenTheTokenEndpointRefuses(204, "application/json", "");
        final String warning = rendered.stream().filter(m -> m.startsWith("Failed to process")).findFirst().orElseThrow();
        assertEquals("Failed to process the OpenID Connect callback: the token endpoint answered HTTP 204 without a body", warning);
    }

    @Test
    public void test_processCallback_aClaimSetThatIsNotJsonIsDescribed() {
        final String claims = "{\"a\\r\\n" + FORGED_LINE + "\":tru}";
        final LoginCredential[] result = new LoginCredential[1];
        final List<String> messages = loggedByCallback(authenticatorReturning(tokenResponseWith(jwtOf(claims))), result);
        assertNull(result[0]);
        assertTrue(messages.contains("Failed to process the OpenID Connect callback: The ID token claim set is not valid JSON."),
                "messages: " + messages);
    }

    @Test
    public void test_processCallback_aTokenUrlJavaCannotParseDoesNotRepeatItself() {
        // new GenericUrl(String) reports the parse error of java.net.URL, which quotes a part of the URL.
        final OpenIdConnectAuthenticator remote = authenticatorWithTokenEndpoint("https://oicuser:URLPASSWORD@host:99999999999/token");
        final IllegalArgumentException e =
                Assertions.assertThrows(IllegalArgumentException.class, () -> remote.getTokenUrl("the-code", null));
        assertEquals("oic.token.server.url is not a valid URL", e.getMessage());
        assertNull(e.getCause());
        final OpenIdConnectAuthenticator quoted = authenticatorWithTokenEndpoint("https://oicuser:URLPASSWORD:x/token");
        final LogCapturingAppender appender = LogCapturingAppender.attach(OpenIdConnectAuthenticator.class.getName(), Level.DEBUG);
        try {
            assertNull(quoted.processCallback(getMockRequest(), "the-code", NONCE, null));
        } finally {
            appender.detach();
        }
        final String all = String.join("\n", appender.renderedEvents());
        assertTrue(all.contains("is not a valid URL"), all);
        assertFalse(all.contains("URLPASSWORD"), "the URL was logged: " + all);
    }

    // ===================================================================================
    //                                                    Claim validation in the callback
    //                                                    ================================

    private List<String> loggedByCallback(final OpenIdConnectAuthenticator authenticator, final LoginCredential[] result) {
        final LogCapturingAppender appender = LogCapturingAppender.attach(OpenIdConnectAuthenticator.class.getName(), Level.DEBUG);
        try {
            result[0] = authenticator.processCallback(getMockRequest(), "the-code", NONCE, null);
        } finally {
            appender.detach();
        }
        final List<String> messages = new ArrayList<>();
        for (final LogEvent event : appender.events()) {
            messages.add(event.getMessage().getFormattedMessage());
        }
        return messages;
    }

    @Test
    public void test_processCallback_acceptsATokenIssuedForTheClient() {
        // The positive control of the tests below: the same call with only the claim under test changed.
        final LoginCredential[] result = new LoginCredential[1];
        final List<String> messages = loggedByCallback(
                authenticatorReturning(tokenResponseWith(jwtOf("{\"email\":\"user@example.com\",\"iss\":\"" + ISSUER + "\"}")), ISSUER),
                result);
        assertNotNull(result[0]);
        assertEquals("{user@example.com}", result[0].toString());
        assertFalse(String.join("\n", messages).contains("Failed to process"), "a failure was logged: " + messages);
    }

    @Test
    public void test_processCallback_withTheAudienceOfAnotherClient() {
        final LoginCredential[] result = new LoginCredential[1];
        final List<String> messages = loggedByCallback(
                authenticatorReturning(tokenResponseWith(jwtOf("{\"email\":\"user@example.com\",\"aud\":\"another-client\"}"))), result);
        assertNull(result[0]);
        assertTrue(messages.contains("Failed to process the OpenID Connect callback: The ID token was not issued for this client:"
                + " aud=another-client, oic.client.id=test-client"), "the warning differs: " + messages);
    }

    @Test
    public void test_processCallback_withAnExpiredToken() {
        final LoginCredential[] result = new LoginCredential[1];
        final List<String> messages = loggedByCallback(
                authenticatorReturning(tokenResponseWith(jwtOf("{\"email\":\"user@example.com\",\"exp\":1700000000}"))), result);
        assertNull(result[0]);
        assertTrue(String.join("\n", messages).contains("The ID token has expired: exp=1700000000, now="),
                "the warning differs: " + messages);
    }

    @Test
    public void test_processCallback_withoutExpiry() {
        assertNull(callbackWith(bareJwtOf("{\"aud\":\"" + CLIENT_ID + "\",\"nonce\":\"" + NONCE + "\",\"email\":\"user@example.com\"}")));
    }

    @Test
    public void test_processCallback_withoutAudience() {
        assertNull(callbackWith(bareJwtOf("{\"exp\":" + FAR_FUTURE_EXP + ",\"nonce\":\"" + NONCE + "\",\"email\":\"user@example.com\"}")));
    }

    @Test
    public void test_processCallback_withAudienceOfAnotherType() {
        // The claim set comes from the provider: a number where a string is expected must end as a refusal.
        assertNull(callbackWith(jwtOf("{\"email\":\"user@example.com\",\"aud\":7}")));
        assertNull(callbackWith(jwtOf("{\"email\":\"user@example.com\",\"aud\":{\"a\":1}}")));
        assertNull(callbackWith(jwtOf("{\"email\":\"user@example.com\",\"exp\":\"soon\"}")));
        assertNull(callbackWith(jwtOf("{\"email\":\"user@example.com\",\"azp\":[\"" + CLIENT_ID + "\"]}")));
    }

    @Test
    public void test_processCallback_withoutAConfiguredClientId() {
        // authenticator itself reads oic.client.id from the (empty) system properties.
        final TokenResponse tr = tokenResponseWith(jwtOf("{\"email\":\"user@example.com\"}"));
        final OpenIdConnectAuthenticator unconfigured = new OpenIdConnectAuthenticator() {
            @Override
            protected TokenResponse getTokenUrl(final String code, final String codeVerifier) {
                return tr;
            }
        };
        assertNull(unconfigured.processCallback(getMockRequest(), "the-code", NONCE, null));
    }

    @Test
    public void test_processCallback_withTheIssuerOfAnotherProvider() {
        final TokenResponse tr = tokenResponseWith(jwtOf("{\"email\":\"user@example.com\",\"iss\":\"https://other.example.com\"}"));
        assertNull(authenticatorReturning(tr, ISSUER).processCallback(getMockRequest(), "the-code", NONCE, null));
        // The same token is accepted while nothing is configured.
        assertNotNull(authenticatorReturning(tr, "").processCallback(getMockRequest(), "the-code", NONCE, null));
    }

    @Test
    public void test_processCallback_tokenValuesCannotStartALogLine() {
        // The token is data from outside: an iss, aud or azp with a line break must not start a line of its own.
        final String forged = "\\n" + FORGED_LINE;
        final String[][] claimSetAndLoggedValue = {
                { "{\"email\":\"user@example.com\",\"iss\":\"https://evil.example.com" + forged + "\"}",
                        "iss=https://evil.example.com?" + FORGED_LINE },
                { "{\"email\":\"user@example.com\",\"iss\":\"" + ISSUER + "\",\"aud\":\"evil" + forged + "\"}", "aud=evil?" + FORGED_LINE },
                { "{\"email\":\"user@example.com\",\"iss\":\"" + ISSUER + "\",\"azp\":\"evil" + forged + "\"}",
                        "azp=evil?" + FORGED_LINE } };
        for (final String[] pair : claimSetAndLoggedValue) {
            final LoginCredential[] result = new LoginCredential[1];
            final List<String> messages = loggedByCallback(authenticatorReturning(tokenResponseWith(jwtOf(pair[0])), ISSUER), result);
            assertNull(result[0]);
            assertSingleLine(messages);
            assertTrue(String.join("\n", messages).contains(pair[1]), "the value was not logged: " + messages);
        }
    }

    // ===================================================================================
    //                                                       Claims that are not an object
    //                                                       =============================

    /** How long a parse may take before the test calls it a hang; the unfixed loop never ends. */
    private static final Duration PARSE_TIMEOUT = Duration.ofSeconds(5);

    /** Documents a provider can send in place of a claim set: valid JSON that is not an object, and empty input. */
    private static final String[] NON_OBJECT_CLAIMS =
            { "[1]", "[]", "[{\"email\":\"user@example.com\"}]", "null", "5", "\"x\"", "true", "4.5" };

    /** Claim sets that stop in the middle of a token, a name, a value or a nesting level. */
    private static final String[] TRUNCATED_CLAIMS = { "{", "{\"email\"", "{\"email\":", "{\"email\":\"user@exam", "{\"a\":[", "{\"a\":[1,",
            "{\"a\":[1", "{\"a\":{", "{\"a\":{\"b\":1", "{\"a\":{\"b\":1}", "" };

    private Throwable parseOutcome(final String claims) {
        return Assertions.assertTimeoutPreemptively(PARSE_TIMEOUT, () -> {
            try {
                authenticator.parseJwtClaim(claims, new HashMap<>());
                return null;
            } catch (final Throwable t) {
                return t;
            }
        }, "parsing never returned: " + claims);
    }

    @Test
    public void test_parseJwtClaim_refusesClaimsThatAreNotAnObject() {
        for (final String claims : NON_OBJECT_CLAIMS) {
            final Throwable t = parseOutcome(claims);
            assertTrue(t instanceof IllegalArgumentException, claims + " -> " + t);
        }
    }

    @Test
    public void test_parseJwtClaim_truncatedClaimsFailAsAnIoOrIllegalArgumentException() {
        // Anything else (the NullPointerException that used to come out of parsePrimitive) is not caught by the
        // callback and leaves the browser on a system error page.
        for (final String claims : TRUNCATED_CLAIMS) {
            final Throwable t = parseOutcome(claims);
            assertTrue(t instanceof IOException || t instanceof IllegalArgumentException, claims + " -> " + t);
        }
    }

    @Test
    public void test_parseObject_requiresTheParserToStandOnAnObject() throws IOException {
        for (final String json : new String[] { "5", "[1]", "\"x\"" }) {
            try (final JsonParser parser = authenticator.jsonFactory.createJsonParser(json)) {
                parser.nextToken();
                Assertions.assertTimeoutPreemptively(PARSE_TIMEOUT,
                        () -> Assertions.assertThrows(IllegalArgumentException.class, () -> authenticator.parseObject(parser), json));
            }
        }
    }

    @Test
    public void test_parseArray_requiresTheParserToStandOnAnArray() throws IOException {
        for (final String json : new String[] { "5", "{\"a\":1}", "\"x\"" }) {
            try (final JsonParser parser = authenticator.jsonFactory.createJsonParser(json)) {
                parser.nextToken();
                Assertions.assertTimeoutPreemptively(PARSE_TIMEOUT,
                        () -> Assertions.assertThrows(IllegalArgumentException.class, () -> authenticator.parseArray(parser), json));
            }
        }
    }

    @Test
    public void test_processCallback_withMalformedClaimsIsOneWarningAndNoCredential() {
        final List<String> claimSets = new ArrayList<>(List.of(NON_OBJECT_CLAIMS));
        claimSets.addAll(List.of(TRUNCATED_CLAIMS));
        for (final String claims : claimSets) {
            final LoginCredential[] result = new LoginCredential[1];
            final LogCapturingAppender appender = LogCapturingAppender.attach(OpenIdConnectAuthenticator.class.getName(), Level.WARN);
            try {
                Assertions.assertTimeoutPreemptively(PARSE_TIMEOUT, () -> {
                    result[0] = authenticatorReturning(tokenResponseWith(bareJwtOf(claims))).processCallback(getMockRequest(), "the-code",
                            NONCE, null);
                }, "the callback never returned: " + claims);
            } finally {
                appender.detach();
            }
            assertNull(result[0], claims);
            final List<LogEvent> warnings = appender.eventsAt(Level.WARN);
            assertEquals(1, warnings.size(), claims + " -> " + appender.renderedEvents());
            assertNull(warnings.get(0).getThrown(), "a stack trace on an anonymous endpoint: " + claims);
            assertTrue(warnings.get(0).getMessage().getFormattedMessage().startsWith("Failed to process the OpenID Connect callback: "),
                    claims + " -> " + warnings.get(0).getMessage().getFormattedMessage());
        }
    }

    @Test
    public void test_parseJwtClaim_stillParsesNestedObjectsAndArrays() throws IOException {
        final Map<String, Object> attributes = new HashMap<>();
        authenticator.parseJwtClaim("{\"a\":{\"b\":[1,{\"c\":[]},[2]]},\"d\":{}}", attributes);
        assertEquals(Map.of("a", Map.of("b", List.of(1L, Map.of("c", List.of()), List.of(2L))), "d", Map.of()), attributes);
    }

    // ===================================================================================
    //                                                            Exponent-form JSON numbers
    //                                                            ==========================

    @Test
    public void test_parseJwtClaim_numberWithAnExponentButNoDot() throws IOException {
        final Map<String, Object> attributes = new HashMap<>();
        authenticator.parseJwtClaim("{\"a\":4e9,\"b\":-4E9,\"c\":4.0e9,\"d\":4000000000,\"e\":2e0}", attributes);
        assertEquals(4.0e9, attributes.get("a"));
        assertEquals(-4.0e9, attributes.get("b"));
        assertEquals(4.0e9, attributes.get("c"));
        assertEquals(4000000000L, attributes.get("d"));
        assertEquals(2.0, attributes.get("e"));
    }

    @Test
    public void test_processCallback_acceptsAnExpiryWrittenWithAnExponent() {
        final LoginCredential credential = callbackWith(jwtOf("{\"email\":\"user@example.com\",\"exp\":4e9}"));
        assertNotNull(credential);
        assertEquals("{user@example.com}", credential.toString());
    }

    // ===================================================================================
    //                                                      A fragment in the token endpoint
    //                                                      ================================

    private static final String FRAGMENT_REFUSAL = "oic.token.server.url must not contain a #fragment";

    @Test
    public void test_requireSecureTokenEndpoint_refusesAFragment() {
        for (final String url : new String[] { "https://idp.example.com/token#frag", "https://idp.example.com/token#",
                "http://127.0.0.1:8080/token#frag", "  https://idp.example.com/token#frag  " }) {
            final IllegalArgumentException e =
                    Assertions.assertThrows(IllegalArgumentException.class, () -> authenticator.requireSecureTokenEndpoint(url), url);
            Assertions.assertEquals(FRAGMENT_REFUSAL, e.getMessage(), url);
        }
    }

    @Test
    public void test_requireSecureTokenEndpoint_httpsRuleComesFirst() {
        final IllegalArgumentException e = Assertions.assertThrows(IllegalArgumentException.class,
                () -> authenticator.requireSecureTokenEndpoint("http://idp.example.com/token#frag"));
        assertEquals(ENDPOINT_REFUSAL, e.getMessage());
    }

    @Test
    public void test_requireSecureTokenEndpoint_aQueryIsNotAFragment() {
        assertAccepted("https://idp.example.com/token?a=b", "https://idp.example.com/token?a=b%23c");
    }

    @Test
    public void test_processCallback_withAFragmentInTheTokenEndpoint() {
        final OpenIdConnectAuthenticator remote = authenticatorWithTokenEndpoint("https://user:s3cr3t@idp.invalid/token#frag");
        final LogCapturingAppender appender = LogCapturingAppender.attach(OpenIdConnectAuthenticator.class.getName(), Level.WARN);
        try {
            assertNull(remote.processCallback(getMockRequest(), "the-code", NONCE, null));
        } finally {
            appender.detach();
        }
        final List<String> warnings = appender.warnings();
        assertEquals(List.of("Failed to process the OpenID Connect callback: " + FRAGMENT_REFUSAL), warnings);
        assertFalse(String.join("\n", warnings).contains("s3cr3t"), "the URL was logged: " + warnings);
    }

    // ===================================================================================
    //                                                          An email that is not a string
    //                                                          =============================

    @Test
    public void test_processCallback_withAnEmailClaimThatIsNotAString() {
        for (final String email : new String[] { "[\"a@example.com\"]", "[\"a@example.com\",\"b@example.com\"]", "42", "true",
                "{\"a\":1}" }) {
            assertNull(callbackWith(jwtOf("{\"email\":" + email + "}")), email);
        }
    }

    // ===================================================================================
    //                                                                     Verified email
    //                                                                     ==============

    /** Sets the key for the given steps only: the properties outlive the test, and the key would refuse the logins of the others. */
    private void withEmailVerifiedRequired(final String value, final Runnable steps) {
        ComponentUtil.getSystemProperties().setProperty(OpenIdConnectAuthenticator.OIC_EMAIL_VERIFIED_REQUIRED, value);
        try {
            steps.run();
        } finally {
            ComponentUtil.getSystemProperties().remove(OpenIdConnectAuthenticator.OIC_EMAIL_VERIFIED_REQUIRED);
        }
    }

    private LoginCredential callbackWithEmailVerified(final String verified) {
        return callbackWith(jwtOf("{\"email\":\"user@example.com\"" + (verified == null ? "" : ",\"email_verified\":" + verified) + "}"));
    }

    @Test
    public void test_processCallback_doesNotCheckEmailVerifiedByDefault() {
        // A provider may send false for accounts an administrator created, and those log in today.
        assertNotNull(callbackWithEmailVerified("false"));
        assertNotNull(callbackWithEmailVerified(null));
    }

    @Test
    public void test_processCallback_doesNotCheckEmailVerifiedUnlessTheKeyIsTrue() {
        for (final String off : new String[] { "false", "", "  ", "1", "yes" }) {
            withEmailVerifiedRequired(off, () -> {
                assertNotNull(callbackWithEmailVerified("false"), "'" + off + "'");
                assertNotNull(callbackWithEmailVerified(null), "'" + off + "'");
            });
        }
    }

    @Test
    public void test_processCallback_withEmailVerifiedRequired() {
        for (final String on : new String[] { "true", "TRUE", " true " }) {
            withEmailVerifiedRequired(on, () -> {
                for (final String verified : new String[] { "true", "\"true\"" }) {
                    assertNotNull(callbackWithEmailVerified(verified), on + verified);
                }
                for (final String unverified : new String[] { null, "false", "\"false\"", "null", "1", "[true]", "{\"a\":true}", "\"\"" }) {
                    assertNull(callbackWithEmailVerified(unverified), on + unverified);
                }
            });
        }
    }

    @Test
    public void test_processCallback_readsEmailVerifiedRequiredForEachLogin() {
        final OpenIdConnectAuthenticator running =
                authenticatorReturning(tokenResponseWith(jwtOf("{\"email\":\"user@example.com\",\"email_verified\":false}")));
        assertNotNull(running.processCallback(getMockRequest(), "the-code", NONCE, null));
        withEmailVerifiedRequired("true", () -> assertNull(running.processCallback(getMockRequest(), "the-code", NONCE, null)));
        assertNotNull(running.processCallback(getMockRequest(), "the-code", NONCE, null));
    }

    @Test
    public void test_processCallback_withAnUnverifiedEmailWarnsOnceWithoutTheAddress() {
        final String issuer = "https://issuer.example.com";
        final OpenIdConnectAuthenticator running = authenticatorReturning(
                tokenResponseWith(jwtOf("{\"iss\":\"" + issuer + "\",\"email\":\"user@example.com\",\"email_verified\":false}")), issuer);
        final LogCapturingAppender appender = LogCapturingAppender.attach(OpenIdConnectAuthenticator.class.getName(), Level.WARN);
        try {
            withEmailVerifiedRequired("true", () -> assertNull(running.processCallback(getMockRequest(), "the-code", NONCE, null)));
        } finally {
            appender.detach();
        }
        final List<String> warnings = appender.warnings();
        assertEquals(1, warnings.size());
        assertTrue(warnings.get(0).contains("oic.email.verified.required"), warnings.get(0));
        assertFalse(warnings.get(0).contains("user@example.com"), warnings.get(0));
    }

    // ===================================================================================
    //                                                                              Nonce
    //                                                                              =====

    private LoginCredential[] callbackWithNonce(final Object idToken, final String expectedNonce, final List<String> messages) {
        final LoginCredential[] result = new LoginCredential[1];
        final LogCapturingAppender appender = LogCapturingAppender.attach(OpenIdConnectAuthenticator.class.getName(), Level.WARN);
        try {
            result[0] =
                    authenticatorReturning(tokenResponseWith(idToken)).processCallback(getMockRequest(), "the-code", expectedNonce, null);
        } finally {
            appender.detach();
        }
        for (final LogEvent event : appender.events()) {
            messages.add(event.getMessage().getFormattedMessage());
        }
        return result;
    }

    @Test
    public void test_getAuthUrl_sendsTheNonceItKeepsInTheSession() {
        final Set<String> nonces = new HashSet<>();
        for (int i = 0; i < 200; i++) {
            final HttpServletRequest request = getMockRequest();
            final String url = authenticator.getAuthUrl(request);
            final String nonce = (String) request.getSession().getAttribute(OpenIdConnectAuthenticator.OIC_NONCE);
            assertNotNull(nonce, "no nonce was stored in the session");
            assertTrue(url.contains("nonce=" + nonce), "the nonce is not in the authentication request: " + url);
            // It is a value of its own, not the state sent in the same request.
            assertFalse(nonce.equals(request.getSession().getAttribute(OpenIdConnectAuthenticator.OIC_STATE)));
            nonces.add(nonce);
        }
        assertEquals(200, nonces.size());
    }

    @Test
    public void test_processCallback_acceptsATokenCarryingTheExpectedNonce() {
        final List<String> messages = new ArrayList<>();
        final LoginCredential[] result = callbackWithNonce(jwtOf("{\"email\":\"user@example.com\"}"), NONCE, messages);
        assertNotNull(result[0]);
        assertFalse(String.join("\n", messages).contains("Failed to process"), "a failure was logged: " + messages);
    }

    @Test
    public void test_processCallback_withAMismatchedNonce() {
        final List<String> messages = new ArrayList<>();
        final LoginCredential[] result =
                callbackWithNonce(jwtOf("{\"email\":\"user@example.com\",\"nonce\":\"another-nonce\"}"), NONCE, messages);
        assertNull(result[0]);
        assertTrue(messages.contains("Failed to process the OpenID Connect callback: The nonce of the ID token is not the one sent in"
                + " the authentication request."), "the warning differs: " + messages);
        // Neither the claim nor the session's value reaches the warning.
        final String logged = String.join("\n", messages);
        assertFalse(logged.contains("another-nonce"));
        assertFalse(logged.contains(NONCE));
    }

    @Test
    public void test_processCallback_withoutANonceClaim() {
        final List<String> messages = new ArrayList<>();
        final LoginCredential[] result = callbackWithNonce(
                bareJwtOf("{\"aud\":\"" + CLIENT_ID + "\",\"exp\":" + FAR_FUTURE_EXP + ",\"email\":\"user@example.com\"}"), NONCE,
                messages);
        assertNull(result[0]);
        assertTrue(messages.contains("Failed to process the OpenID Connect callback: The ID token has no nonce claim that is a string."),
                "the warning differs: " + messages);
    }

    @Test
    public void test_processCallback_withANonceClaimOfAnotherType() {
        for (final String nonce : new String[] { "7", "null", "[\"" + NONCE + "\"]", "{\"a\":1}", "true" }) {
            assertNull(callbackWith(jwtOf("{\"email\":\"user@example.com\",\"nonce\":" + nonce + "}")), nonce);
        }
    }

    @Test
    public void test_processCallback_withoutAnExpectedNonce() {
        // The session held none: a token that carries a nonce still cannot be tied to this login.
        for (final String expected : new String[] { null, "", " " }) {
            final List<String> messages = new ArrayList<>();
            final LoginCredential[] result = callbackWithNonce(jwtOf("{\"email\":\"user@example.com\"}"), expected, messages);
            assertNull(result[0], "expected=" + expected);
            assertTrue(messages.contains("Failed to process the OpenID Connect callback: No nonce was issued for this login, so the ID"
                    + " token cannot be matched to it."), "the warning differs: " + messages);
        }
        // A token without any nonce does not slip through when the session has none either.
        assertNull(authenticatorReturning(tokenResponseWith(jwtOf("{\"nonce\":null}"))).processCallback(getMockRequest(), "c", null, null));
    }

    @Test
    public void test_getLoginCredential_acceptsTheCallbackOfItsOwnRequestAndConsumesTheNonce() {
        final OpenIdConnectAuthenticator local = authenticatorReturning(tokenResponseWith(jwtOf("{\"email\":\"user@example.com\"}")));
        final MockletHttpServletRequest request = getMockRequest();
        request.getSession().setAttribute(OpenIdConnectAuthenticator.OIC_STATE, "the-state");
        request.getSession().setAttribute(OpenIdConnectAuthenticator.OIC_NONCE, NONCE);
        request.setParameter("state", "the-state");
        request.setParameter("code", "the-code");

        final LoginCredential credential = local.getLoginCredential();
        assertNotNull(credential);
        assertFalse(credential instanceof ActionResponseCredential);
        assertNull(request.getSession().getAttribute(OpenIdConnectAuthenticator.OIC_STATE));
        assertNull(request.getSession().getAttribute(OpenIdConnectAuthenticator.OIC_NONCE));

        // The same callback again -- a replay -- finds neither value and gets no credential: the flow starts over.
        final LoginCredential replay = local.getLoginCredential();
        assertTrue(replay instanceof ActionResponseCredential, "a replayed callback logged in");
    }

    @Test
    public void test_getLoginCredential_aMismatchedNonceIsRefusedAndStillConsumed() {
        final OpenIdConnectAuthenticator local =
                authenticatorReturning(tokenResponseWith(jwtOf("{\"email\":\"user@example.com\",\"nonce\":\"another-nonce\"}")));
        final MockletHttpServletRequest request = getMockRequest();
        request.getSession().setAttribute(OpenIdConnectAuthenticator.OIC_STATE, "the-state");
        request.getSession().setAttribute(OpenIdConnectAuthenticator.OIC_NONCE, NONCE);
        request.setParameter("state", "the-state");
        request.setParameter("code", "the-code");

        assertNull(local.getLoginCredential());
        assertNull(request.getSession().getAttribute(OpenIdConnectAuthenticator.OIC_NONCE));
        // Retrying the same callback cannot be matched to anything any more.
        assertTrue(local.getLoginCredential() instanceof ActionResponseCredential);
    }

    @Test
    public void test_getLoginCredential_theNonceIsDroppedWhenTheStateDoesNotMatch() {
        final MockletHttpServletRequest request = getMockRequest();
        request.getSession().setAttribute(OpenIdConnectAuthenticator.OIC_STATE, "the-state");
        request.getSession().setAttribute(OpenIdConnectAuthenticator.OIC_NONCE, NONCE);
        request.setParameter("state", "a-different-state");
        request.setParameter("code", "the-code");

        // The old nonce is gone; the redirect that starts the fresh request issues its own.
        assertTrue(authenticator.getLoginCredential() instanceof ActionResponseCredential);
        assertNull(request.getSession().getAttribute(OpenIdConnectAuthenticator.OIC_NONCE));
    }

    @Test
    public void test_getLoginCredential_aCallbackWithoutTheSessionNonceIsRefused() {
        // A session that has the state but no nonce, as one started before the nonce was added has.
        final OpenIdConnectAuthenticator local = authenticatorReturning(tokenResponseWith(jwtOf("{\"email\":\"user@example.com\"}")));
        final MockletHttpServletRequest request = getMockRequest();
        request.getSession().setAttribute(OpenIdConnectAuthenticator.OIC_STATE, "the-state");
        request.setParameter("state", "the-state");
        request.setParameter("code", "the-code");

        assertNull(local.getLoginCredential());
    }

    // ===================================================================================
    //                                                                                PKCE
    //                                                                                ====
    /** The query parameters of an authorization URL, decoded. */
    private static Map<String, String> queryOf(final String url) {
        final Map<String, String> params = new HashMap<>();
        for (final String pair : url.substring(url.indexOf('?') + 1).split("&")) {
            // an empty value is written without the "="
            final int eq = pair.indexOf('=') < 0 ? pair.length() : pair.indexOf('=');
            params.put(java.net.URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8),
                    eq == pair.length() ? "" : java.net.URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8));
        }
        return params;
    }

    @Test
    public void test_createCodeChallenge_isTheS256OfTheVerifier() {
        // The worked example of RFC 7636 appendix B.
        assertEquals("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                OpenIdConnectAuthenticator.createCodeChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"));
    }

    @Test
    public void test_generateCodeVerifier_isUnreservedAndNeverRepeats() {
        final Set<String> verifiers = new HashSet<>();
        for (int i = 0; i < 200; i++) {
            final String verifier = authenticator.generateCodeVerifier();
            // RFC 7636 section 4.1: 43 to 128 characters of [A-Za-z0-9-._~]
            assertTrue(verifier.matches("[A-Za-z0-9\\-._~]{43,128}"), "not a code verifier: " + verifier);
            verifiers.add(verifier);
        }
        assertEquals(200, verifiers.size());
    }

    @Test
    public void test_getAuthUrl_carriesTheS256ChallengeOfTheVerifierInTheSession() {
        final HttpServletRequest request = getMockRequest();

        final Map<String, String> query = queryOf(authenticator.getAuthUrl(request));

        final String verifier = (String) request.getSession().getAttribute(OpenIdConnectAuthenticator.OIC_CODE_VERIFIER);
        assertNotNull(verifier, "no verifier was kept for the callback");
        assertEquals("S256", query.get("code_challenge_method"));
        assertEquals(OpenIdConnectAuthenticator.createCodeChallenge(verifier), query.get("code_challenge"));
        assertFalse(query.containsValue(verifier), "the verifier went out in the authorization request");
        // what the request carried before PKCE is still there
        assertEquals("code", query.get("response_type"));
        assertEquals(request.getSession().getAttribute(OpenIdConnectAuthenticator.OIC_STATE), query.get("state"));
        assertEquals(request.getSession().getAttribute(OpenIdConnectAuthenticator.OIC_NONCE), query.get("nonce"));
    }

    @Test
    public void test_getAuthUrl_issuesANewVerifierPerRequest() {
        final HttpServletRequest request = getMockRequest();
        authenticator.getAuthUrl(request);
        final String first = (String) request.getSession().getAttribute(OpenIdConnectAuthenticator.OIC_CODE_VERIFIER);
        authenticator.getAuthUrl(request);
        final String second = (String) request.getSession().getAttribute(OpenIdConnectAuthenticator.OIC_CODE_VERIFIER);

        assertFalse(first.equals(second), "the verifier was reused");
    }

    @Test
    public void test_getAuthUrl_withPkceTurnedOff() {
        for (final String off : new String[] { "false", "FALSE", "  false " }) {
            ComponentUtil.getSystemProperties().setProperty(OpenIdConnectAuthenticator.OIC_PKCE, off);
            final HttpServletRequest request = getMockRequest();
            // a verifier left by an earlier request of the session must not outlive this one
            request.getSession().setAttribute(OpenIdConnectAuthenticator.OIC_CODE_VERIFIER, "stale");

            final Map<String, String> query = queryOf(authenticator.getAuthUrl(request));

            assertFalse(query.containsKey("code_challenge"), off);
            assertFalse(query.containsKey("code_challenge_method"), off);
            assertNull(request.getSession().getAttribute(OpenIdConnectAuthenticator.OIC_CODE_VERIFIER), off);
            // and nothing else changed
            assertNotNull(query.get("state"));
            assertNotNull(query.get("nonce"));
        }
    }

    @Test
    public void test_getAuthUrl_pkceStaysOnUnlessTheKeyIsFalse() {
        // absent is covered by the tests above; a value that is not "false" must not switch it off
        for (final String on : new String[] { "true", "", "  ", "0", "no", "off" }) {
            ComponentUtil.getSystemProperties().setProperty(OpenIdConnectAuthenticator.OIC_PKCE, on);
            final Map<String, String> query = queryOf(authenticator.getAuthUrl(getMockRequest()));
            Assertions.assertEquals("S256", query.get("code_challenge_method"), "'" + on + "'");
        }
    }

    /** An authenticator whose token endpoint is a stub that notes the verifier it is given. */
    private OpenIdConnectAuthenticator verifierRecording(final String[] seen, final int[] calls) {
        return new OpenIdConnectAuthenticator() {
            @Override
            protected TokenResponse getTokenUrl(final String code, final String codeVerifier) {
                calls[0]++;
                seen[0] = codeVerifier;
                return tokenResponseWith(jwtOf("{\"email\":\"user@example.com\"}"));
            }

            @Override
            protected String getOicClientId() {
                return CLIENT_ID;
            }

            @Override
            protected String getOicIssuer() {
                return "";
            }
        };
    }

    @Test
    public void test_getLoginCredential_redeemsTheCodeWithTheVerifierOfThisLogin() {
        final MockletHttpServletRequest request = getMockRequest();
        authenticator.getAuthUrl(request);
        final String verifier = (String) request.getSession().getAttribute(OpenIdConnectAuthenticator.OIC_CODE_VERIFIER);
        // the stub's token carries NONCE, so the session has to hold it for the callback to succeed
        request.getSession().setAttribute(OpenIdConnectAuthenticator.OIC_NONCE, NONCE);
        request.setParameter("state", (String) request.getSession().getAttribute(OpenIdConnectAuthenticator.OIC_STATE));
        request.setParameter("code", "the-code");
        final String[] seen = new String[1];
        final int[] calls = new int[1];

        final LoginCredential credential = verifierRecording(seen, calls).getLoginCredential();

        assertTrue(credential instanceof OpenIdConnectCredential);
        assertEquals(1, calls[0]);
        assertEquals(verifier, seen[0]);
        // consumed with the state, so a replayed callback cannot reuse it
        assertNull(request.getSession().getAttribute(OpenIdConnectAuthenticator.OIC_CODE_VERIFIER));
    }

    @Test
    public void test_getLoginCredential_dropsTheVerifierOfARefusedCallback() {
        final MockletHttpServletRequest request = getMockRequest();
        authenticator.getAuthUrl(request);
        request.setParameter("state", "not-the-state");
        request.setParameter("code", "the-code");
        final int[] calls = new int[1];

        final LoginCredential credential = verifierRecording(new String[1], calls).getLoginCredential();

        // the same outcome as before PKCE: a fresh authorization request, and no token request
        assertTrue(credential instanceof ActionResponseCredential);
        assertEquals(0, calls[0]);
        assertNull(request.getSession().getAttribute(OpenIdConnectAuthenticator.OIC_CODE_VERIFIER));
    }

    @Test
    public void test_getLoginCredential_withoutAVerifierSendsNone() {
        // a login that began without a challenge (PKCE off, or started by a node that predates it)
        final MockletHttpServletRequest request = getMockRequest();
        request.getSession().setAttribute(OpenIdConnectAuthenticator.OIC_STATE, "the-state");
        request.getSession().setAttribute(OpenIdConnectAuthenticator.OIC_NONCE, NONCE);
        request.setParameter("state", "the-state");
        request.setParameter("code", "the-code");
        final String[] seen = { "unset" };
        final int[] calls = new int[1];

        final LoginCredential credential = verifierRecording(seen, calls).getLoginCredential();

        assertTrue(credential instanceof OpenIdConnectCredential);
        assertEquals(1, calls[0]);
        assertNull(seen[0]);
    }

    /** The form the token endpoint received, decoded; the stub answers with a valid token. */
    private Map<String, String> tokenRequestSentWith(final String codeVerifier) throws IOException {
        final String body = "{\"access_token\":\"access-token\",\"token_type\":\"Bearer\",\"expires_in\":300}";
        final Map<String, String> form = new HashMap<>();
        final HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
        server.createContext("/token", exchange -> {
            final String received = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            for (final String pair : received.split("&")) {
                final int eq = pair.indexOf('=') < 0 ? pair.length() : pair.indexOf('=');
                form.put(java.net.URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8),
                        eq == pair.length() ? "" : java.net.URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8));
            }
            final byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(bytes);
            }
        });
        server.start();
        try {
            authenticatorWithTokenEndpoint("http://127.0.0.1:" + server.getAddress().getPort() + "/token").getTokenUrl("the-code",
                    codeVerifier);
        } finally {
            server.stop(0);
        }
        return form;
    }

    @Test
    public void test_getTokenUrl_sendsTheVerifierWithTheRestOfTheTokenRequest() throws IOException {
        final Map<String, String> form = tokenRequestSentWith("the-verifier");

        assertEquals("the-verifier", form.get("code_verifier"));
        // the request of before PKCE, unchanged
        assertEquals("authorization_code", form.get("grant_type"));
        assertEquals("the-code", form.get("code"));
        assertEquals(CLIENT_ID, form.get("client_id"));
        assertTrue(form.containsKey("client_secret"));
        assertTrue(form.containsKey("redirect_uri"));
    }

    @Test
    public void test_getTokenUrl_withoutAVerifierSendsNoCodeVerifier() throws IOException {
        for (final String none : new String[] { null, "", "  " }) {
            final Map<String, String> form = tokenRequestSentWith(none);

            assertFalse(form.containsKey("code_verifier"), "'" + none + "'");
            assertEquals("authorization_code", form.get("grant_type"));
            assertEquals("the-code", form.get("code"));
            assertEquals(CLIENT_ID, form.get("client_id"));
        }
    }

    // ===================================================================================
    //                                                        Control characters in the user id
    //                                                        =================================

    /** Runs a callback whose email claim is the given JSON string literal body and returns what it logged at WARN. */
    private List<String> warningsOfCallbackWithEmail(final String emailJson, final boolean expectRefusal) {
        final LogCapturingAppender appender = LogCapturingAppender.attach(OpenIdConnectAuthenticator.class.getName(), Level.DEBUG);
        try {
            final LoginCredential credential = callbackWith(jwtOf("{\"email\":\"" + emailJson + "\"}"));
            assertEquals(expectRefusal, credential == null);
            // the reminder that oic.issuer is not set is logged by every callback; it is not what is tested here
            return appender.warnings().stream().filter(w -> !w.startsWith("oic.issuer is not set")).toList();
        } finally {
            appender.detach();
        }
    }

    private void assertEmailRefused(final String emailJson, final String code) {
        assertEmailRefused(emailJson, "control", code);
    }

    private void assertEmailRefused(final String emailJson, final String kind, final String code) {
        final List<String> warnings = warningsOfCallbackWithEmail(emailJson, true);

        assertEquals(1, warnings.size(), String.valueOf(warnings));
        final String warning = warnings.get(0);
        assertTrue(warning.startsWith("The email claim, which is the user id, contains the " + kind + " character " + code + " at"),
                warning);
        // the reason is named, the value is not repeated, and nothing in the line can break it or hide in it
        assertFalse(warning.contains("example.com"), warning);
        assertFalse(warning.matches("(?s).*[\\p{Cc}\\p{Cf}\\u2028\\u2029].*"), warning);
    }

    private void assertEmailKept(final String emailJson, final String expectedName) {
        assertTrue(warningsOfCallbackWithEmail(emailJson, false).isEmpty());
        final LoginCredential credential = callbackWith(jwtOf("{\"email\":\"" + emailJson + "\"}"));
        assertEquals("{" + expectedName + "}", credential.toString());
        assertEquals(expectedName, ((OpenIdConnectCredential) credential).getUserId());
    }

    @Test
    public void test_processCallback_withANewLineInTheEmailIsRefused() {
        assertEmailRefused("ali\\nce@example.com", "U+000A");
    }

    @Test
    public void test_processCallback_withATrailingNewLineInTheEmailIsRefused() {
        assertEmailRefused("alice@example.com\\n", "U+000A");
    }

    @Test
    public void test_processCallback_withATabInTheEmailIsRefused() {
        assertEmailRefused("ali\\tce@example.com", "U+0009");
    }

    @Test
    public void test_processCallback_withACarriageReturnInTheEmailIsRefused() {
        assertEmailRefused("ali\\rce@example.com", "U+000D");
    }

    @Test
    public void test_processCallback_withNulInTheEmailIsRefused() {
        assertEmailRefused("ali\\u0000ce@example.com", "U+0000");
    }

    @Test
    public void test_processCallback_withANextLineCharacterInTheEmailIsRefused() {
        assertEmailRefused("ali\\u0085ce@example.com", "U+0085");
    }

    @Test
    public void test_processCallback_withALineSeparatorInTheEmailIsRefused() {
        assertEmailRefused("ali\\u2028ce@example.com", "U+2028");
    }

    @Test
    public void test_processCallback_withAParagraphSeparatorInTheEmailIsRefused() {
        assertEmailRefused("ali\\u2029ce@example.com", "U+2029");
    }

    @Test
    public void test_processCallback_withARightToLeftOverrideInTheEmailIsRefused() {
        assertEmailRefused("alice\\u202emoc.elpmaxe@example.com", "format", "U+202E");
    }

    @Test
    public void test_processCallback_withAZeroWidthSpaceInTheEmailIsRefused() {
        assertEmailRefused("ali\\u200bce@example.com", "format", "U+200B");
    }

    @Test
    public void test_processCallback_withAByteOrderMarkInTheEmailIsRefused() {
        assertEmailRefused("\\ufeffalice@example.com", "format", "U+FEFF");
    }

    @Test
    public void test_processCallback_withATagCharacterInTheEmailIsRefused() {
        // U+E0041 is outside the BMP, so it arrives as a surrogate pair and is still judged as one character
        assertEmailRefused("alice\\udb40\\udc41@example.com", "format", "U+E0041");
    }

    @Test
    public void test_processCallback_withAnAccentedLetterOrACombiningMarkInTheEmailKeepsItExactly() {
        assertEmailKept("jos\\u00e9@example.com", "jos\u00e9@example.com");
        // e followed by U+0301 COMBINING ACUTE ACCENT is a mark (Mn), not a format character
        assertEmailKept("jose\\u0301@example.com", "jose\u0301@example.com");
        assertEmailKept("\\u30e6\\u30fc\\u30b6\\u30fc@example.jp", "\u30e6\u30fc\u30b6\u30fc@example.jp");
    }

    @Test
    public void test_processCallback_withSpacesAndPunctuationInTheEmailKeepsItExactly() {
        assertEmailKept("first last@example.com", "first last@example.com");
        assertEmailKept("o'brien+tag@example.com", "o'brien+tag@example.com");
    }

    @Test
    public void test_processCallback_withLettersOfOtherScriptsInTheEmailKeepsItExactly() {
        assertEmailKept("Zo\\u00eb \\u5c71\\u7530@example.com", "Zo\u00eb \u5c71\u7530@example.com");
    }

    @Test
    public void test_processCallback_withANoBreakSpaceAndASupplementaryCharacterInTheEmailKeepsItExactly() {
        assertEmailKept("a\\u00a0b\\ud83d\\ude00@example.com", "a\u00a0b\uD83D\uDE00@example.com");
    }

    @Test
    public void test_describeControlCharacter_findsEveryControlAndSeparatorCharacter() {
        for (final String bad : new String[] { "\u0000", "\u0001", "\t", "\n", "\r", "\u001f", "\u007f", "\u0085", "\u009f", "\u2028",
                "\u2029" }) {
            final String described = OpenIdConnectAuthenticator.describeControlCharacter("ab" + bad + "cd");
            assertEquals(String.format("the control character U+%04X at position 2 of 5", (int) bad.charAt(0)), described);
        }
        assertEquals("the control character U+000A at position 0 of 1", OpenIdConnectAuthenticator.describeControlCharacter("\n"));
        // after a supplementary character the position is that of the char in the string
        assertEquals("the control character U+0009 at position 2 of 3",
                OpenIdConnectAuthenticator.describeControlCharacter("\uD83D\uDE00\t"));
    }

    @Test
    public void test_describeControlCharacter_findsEveryFormatCharacter() {
        // bidirectional embeddings, overrides and isolates, zero-width characters, word joiner, BOM, soft hyphen
        for (final String bad : new String[] { "\u00ad", "\u200b", "\u200e", "\u202a", "\u202e", "\u2060", "\u2066", "\u2069", "\ufeff" }) {
            final String described = OpenIdConnectAuthenticator.describeControlCharacter("ab" + bad + "cd");
            assertEquals(String.format("the format character U+%04X at position 2 of 5", (int) bad.charAt(0)), described);
        }
        // the tag characters are outside the BMP: they are judged by code point, not as two surrogate halves
        assertEquals("the format character U+E0041 at position 2 of 6",
                OpenIdConnectAuthenticator.describeControlCharacter("ab\uDB40\uDC41cd"));
        assertEquals("the format character U+E0001 at position 0 of 2",
                OpenIdConnectAuthenticator.describeControlCharacter("\uDB40\uDC01"));
    }

    @Test
    public void test_describeControlCharacter_acceptsTheZeroWidthNonJoinerAndJoiner() {
        // they are format characters (Cf), but part of the spelling of words: Persian "mi-khaham" with U+200C, a
        // Devanagari conjunct shown half-formed with U+200D, and an emoji ZWJ sequence
        for (final String name : new String[] { "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645", "\u0915\u094d\u200d\u0937",
                "\ud83d\udc68\u200d\ud83d\udcbb", "a\u200cb\u200dc" }) {
            assertNull(OpenIdConnectAuthenticator.describeControlCharacter(name), name);
        }
        // the other zero-width characters are still refused
        assertEquals("the format character U+200B at position 1 of 3", OpenIdConnectAuthenticator.describeControlCharacter("a\u200bb"));
        assertEquals("the format character U+2060 at position 1 of 3", OpenIdConnectAuthenticator.describeControlCharacter("a\u2060b"));
    }

    @Test
    public void test_processCallback_withAZeroWidthNonJoinerOrJoinerInTheEmailKeepsItExactly() {
        // U+200C and U+200D are part of the spelling of words in scripts such as Persian and the Indic ones, and an
        // internationalized address may carry them
        assertEmailKept("\\u0645\\u06cc\\u200c\\u062e\\u0648\\u0627\\u0647\\u0645@example.com",
                "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645@example.com");
        assertEmailKept("\\u0915\\u094d\\u200d\\u0937@example.com", "\u0915\u094d\u200d\u0937@example.com");
    }

    @Test
    public void test_describeControlCharacter_leavesOrdinaryNamesAlone() {
        assertNull(OpenIdConnectAuthenticator.describeControlCharacter(null));
        assertNull(OpenIdConnectAuthenticator.describeControlCharacter(""));
        for (final String name : new String[] { "alice@example.com", "first last", "o'brien+tag@example.com", "Zo\u00eb \u5c71\u7530",
                "a\u00a0b", "emoji\uD83D\uDE00", "\u30e6\u30fc\u30b6\u30fc@example.jp", "jos\u00e9@example.com",
                "jose\u0301@example.com" }) {
            assertNull(OpenIdConnectAuthenticator.describeControlCharacter(name), name);
        }
    }

    @Test
    public void test_describeFetchFailure_namesTheKindOfFailureAndNotTheUrl() {
        final String url = "https://user:SECRET-MARKER@idp.example.com/jwks";
        assertEquals("the host name could not be resolved (UnknownHostException)",
                OpenIdConnectAuthenticator.describeFetchFailure(new java.net.UnknownHostException("idp.example.com")));
        assertEquals("the connection or the response timed out (SocketTimeoutException)",
                OpenIdConnectAuthenticator.describeFetchFailure(new java.net.SocketTimeoutException("Read timed out")));
        assertEquals("the connection was refused or could not be made (ConnectException)",
                OpenIdConnectAuthenticator.describeFetchFailure(new java.net.ConnectException("Connection refused")));
        assertEquals("there is no route to the host (NoRouteToHostException)",
                OpenIdConnectAuthenticator.describeFetchFailure(new java.net.NoRouteToHostException("No route to host")));
        assertEquals("the TLS connection could not be established (SSLHandshakeException)",
                OpenIdConnectAuthenticator.describeFetchFailure(new javax.net.ssl.SSLHandshakeException("PKIX path building failed")));
        assertEquals("the request could not be made (IllegalArgumentException)",
                OpenIdConnectAuthenticator.describeFetchFailure(new IllegalArgumentException(url)));
        // the message of a FileNotFoundException is the URL, which may carry credentials
        final String described = OpenIdConnectAuthenticator.describeFetchFailure(new java.io.FileNotFoundException(url));
        assertEquals("the connection failed (FileNotFoundException)", described);
        assertFalse(described.contains("SECRET-MARKER"));
    }

    // ===================================================================================
    //                                                                        Group values
    //                                                                        ============

    @Test
    public void test_processCallback_withARightToLeftOverrideInAGroupIsRefused() {
        assertGroupsRefused("[\"users\",\"sales\\u202enimda\"]", "value 2 of 2", "format", "U+202E");
    }

    @Test
    public void test_processCallback_withAZeroWidthSpaceInAGroupIsRefused() {
        assertGroupsRefused("[\"sales\\u200b\",\"users\"]", "value 1 of 2", "format", "U+200B");
    }

    @Test
    public void test_processCallback_withALineBreakInAGroupIsRefused() {
        assertGroupsRefused("[\"sales\\r\\naction:LOGIN\"]", "value 1 of 1", "control", "U+000D");
        // an element of an array is used as it is, so a line break at its end is part of the name
        assertGroupsRefused("[\"sales\\n\"]", "value 1 of 1", "control", "U+000A");
    }

    @Test
    public void test_processCallback_withAnUnusableCharacterInASingleStringGroupIsRefused() {
        assertGroupsRefused("\"sales\\u0085admin\"", "value 1 of 1", "control", "U+0085");
        assertGroupsRefused("\"\\ufeffsales\"", "value 1 of 1", "format", "U+FEFF");
    }

    @Test
    public void test_processCallback_withOrdinaryGroupsKeepsThemExactly() {
        assertGroupsKept("[\"DOMAIN\\\\sales\",\"Zo\\u00eb \\u5c71\\u7530\",\"a\\u00a0b\\ud83d\\ude00\"]", "DOMAIN\\sales",
                "Zo\u00eb \u5c71\u7530", "a\u00a0b\uD83D\uDE00");
        // U+200C and U+200D are part of the spelling of words, as in the user name
        assertGroupsKept("[\"\\u0645\\u06cc\\u200c\\u062e\",\"\\u0915\\u094d\\u200d\\u0937\"]", "\u0645\u06cc\u200c\u062e",
                "\u0915\u094d\u200d\u0937");
        // a single string is trimmed before it is used, so the white space around it is not part of the name
        assertGroupsKept("\" \\tsales\\r\\n\"", "sales");
        assertGroupsKept("[]");
    }

    @Test
    public void test_processCallback_doesNotJudgeTheConfiguredDefaultGroups() {
        ComponentUtil.getSystemProperties().setProperty("oic.default.groups", "sales\u200b");
        try {
            assertNotNull(callbackWith(jwtOf("{\"email\":\"user@example.com\"}")));
            assertNotNull(callbackWith(jwtOf("{\"email\":\"user@example.com\",\"groups\":null}")));
        } finally {
            ComponentUtil.getSystemProperties().remove("oic.default.groups");
        }
    }

    private void assertGroupsRefused(final String groupsJson, final String position, final String kind, final String code) {
        final LoginCredential[] result = new LoginCredential[1];
        final LogCapturingAppender appender = LogCapturingAppender.attach(OpenIdConnectAuthenticator.class.getName(), Level.WARN);
        try {
            result[0] = callbackWith(jwtOf("{\"email\":\"user@example.com\",\"groups\":" + groupsJson + "}"));
        } finally {
            appender.detach();
        }
        assertNull(result[0], groupsJson);
        // the reminder that oic.issuer is not set is logged by every callback; it is not what is tested here
        final List<String> warnings = appender.warnings().stream().filter(w -> !w.startsWith("oic.issuer is not set")).toList();
        assertEquals(1, warnings.size(), String.valueOf(warnings));
        final String warning = warnings.get(0);
        assertTrue(warning.startsWith("The " + position + " of the groups claim contains the " + kind + " character " + code + " at"),
                warning);
        // neither the group nor the user is repeated, and nothing in the line can break it or hide in it
        assertFalse(warning.contains("sales"), warning);
        assertFalse(warning.contains("example.com"), warning);
        assertFalse(warning.matches("(?s).*[\\p{Cc}\\p{Cf}\\u2028\\u2029].*"), warning);
    }

    private void assertGroupsKept(final String groupsJson, final String... expected) {
        final LoginCredential credential = callbackWith(jwtOf("{\"email\":\"user@example.com\",\"groups\":" + groupsJson + "}"));
        assertNotNull(credential, groupsJson);
        assertEquals(List.of(expected), List.of(((OpenIdConnectCredential) credential).getUserGroups()));
    }
}
