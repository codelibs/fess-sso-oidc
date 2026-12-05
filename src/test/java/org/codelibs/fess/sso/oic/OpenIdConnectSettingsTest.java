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

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.codelibs.core.misc.DynamicProperties;
import org.codelibs.fess.mylasta.direction.FessConfig;
import org.codelibs.fess.unit.UnitFessTestCase;
import org.codelibs.fess.util.ComponentUtil;
import org.codelibs.fess.util.TestConfigEnv;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInfo;

/**
 * Where the {@code oic.*} settings are read from: system.properties, {@code -Dfess.system.<key>} and
 * {@code FESS_SYSTEM_<KEY>}, in the order the administration screen of Fess shows them.
 */
public class OpenIdConnectSettingsTest extends UnitFessTestCase {

    private static final List<String> KEYS =
            List.of("oic.auth.server.url", "oic.token.server.url", "oic.client.id", "oic.client.secret", "oic.scope", "oic.redirect.url",
                    "oic.base.url", "oic.issuer", "oic.jwks.uri", "oic.pkce", "oic.default.groups", "oic.default.roles");

    private final Map<String, String> environment = new HashMap<>();

    @Override
    protected void setUp(final TestInfo testInfo) throws Exception {
        super.setUp(testInfo);
        ComponentUtil.setFessConfig(new FessConfig.SimpleImpl() {
            private static final long serialVersionUID = 1L;
        });
        clearSettings();
        TestConfigEnv.set(environment);
    }

    @Override
    protected void tearDown(final TestInfo testInfo) throws Exception {
        clearSettings();
        TestConfigEnv.reset();
        super.tearDown(testInfo);
    }

    private void clearSettings() {
        final DynamicProperties systemProperties = ComponentUtil.getSystemProperties();
        for (final String key : KEYS) {
            systemProperties.remove(key);
            System.clearProperty("fess.system." + key);
        }
    }

    private static String variable(final String key) {
        return "FESS_SYSTEM_" + key.replace('.', '_').toUpperCase(java.util.Locale.ROOT);
    }

    private static List<String> readSettings(final OpenIdConnectAuthenticator authenticator) {
        final List<String> values = new ArrayList<>();
        values.add(authenticator.getOicAuthServerUrl());
        values.add(authenticator.getOicTokenServerUrl());
        values.add(authenticator.getOicClientId());
        values.add(authenticator.getOicClientSecret());
        values.add(authenticator.getOicScope());
        values.add(authenticator.getOicRedirectUrl());
        values.add(authenticator.getOicIssuer());
        values.add(authenticator.getOicJwksUri());
        values.add(Boolean.toString(authenticator.isOicPkceEnabled()));
        values.add(String.join(",", OpenIdConnectCredential.getDefaultGroupsAsArray()));
        values.add(String.join(",", OpenIdConnectCredential.getDefaultRolesAsArray()));
        return values;
    }

    private static Map<String, String> givenValues() {
        final Map<String, String> values = new HashMap<>();
        values.put("oic.auth.server.url", "https://op.example/auth");
        values.put("oic.token.server.url", "https://op.example/token");
        values.put("oic.client.id", "client");
        values.put("oic.client.secret", "secret");
        values.put("oic.scope", "openid email");
        values.put("oic.redirect.url", "https://fess.example/sso/");
        values.put("oic.issuer", "https://op.example");
        values.put("oic.jwks.uri", "https://op.example/jwks");
        values.put("oic.pkce", "false");
        values.put("oic.default.groups", "g1");
        values.put("oic.default.roles", "r1");
        return values;
    }

    private static final List<String> GIVEN = List.of("https://op.example/auth", "https://op.example/token", "client", "secret",
            "openid email", "https://fess.example/sso/", "https://op.example", "https://op.example/jwks", "false", "g1", "r1");

    @Test
    public void test_settingsGivenByJvmOptionsAreRead() {
        givenValues().forEach((key, value) -> System.setProperty("fess.system." + key, value));

        assertEquals(GIVEN.toString(), readSettings(new OpenIdConnectAuthenticator()).toString());
    }

    @Test
    public void test_settingsGivenByEnvironmentVariablesAreRead() {
        givenValues().forEach((key, value) -> environment.put(variable(key), value));
        TestConfigEnv.set(environment);

        assertEquals(GIVEN.toString(), readSettings(new OpenIdConnectAuthenticator()).toString());
    }

    @Test
    public void test_baseUrlGivenOutsideSystemPropertiesBuildsTheRedirectUrl() {
        System.setProperty("fess.system.oic.base.url", "https://option.example/");
        assertEquals("https://option.example/sso/", new OpenIdConnectAuthenticator().getOicRedirectUrl());

        System.clearProperty("fess.system.oic.base.url");
        environment.put("FESS_SYSTEM_OIC_BASE_URL", "https://variable.example");
        TestConfigEnv.set(environment);
        assertEquals("https://variable.example/sso/", new OpenIdConnectAuthenticator().getOicRedirectUrl());
    }

    @Test
    public void test_precedenceOfTheSources() {
        final OpenIdConnectAuthenticator authenticator = new OpenIdConnectAuthenticator();
        environment.put("FESS_SYSTEM_OIC_CLIENT_SECRET", "variable");
        TestConfigEnv.set(environment);
        assertEquals("variable", authenticator.getOicClientSecret());

        // an empty option does not hide the variable
        System.setProperty("fess.system.oic.client.secret", "");
        assertEquals("variable", authenticator.getOicClientSecret());

        // an option with a value wins over the variable, and is seen when it changes at runtime
        System.setProperty("fess.system.oic.client.secret", "option");
        assertEquals("option", authenticator.getOicClientSecret());

        // system.properties wins over both, even with an empty value
        ComponentUtil.getSystemProperties().setProperty("oic.client.secret", "stored");
        assertEquals("stored", authenticator.getOicClientSecret());
        ComponentUtil.getSystemProperties().setProperty("oic.client.secret", "");
        assertEquals("", authenticator.getOicClientSecret());
    }

    @Test
    public void test_emptyOptionWithoutVariableIsAnEmptyValue() {
        // as on the administration screen: the key is given, with nothing in it
        System.setProperty("fess.system.oic.redirect.url", "");

        assertEquals("", new OpenIdConnectAuthenticator().getOicRedirectUrl());
    }
}
