# Upgrading

Notes for moving an existing installation of this plugin to a newer release.

## Upgrading to 15.10

**`oic.*` settings given by a JVM option or an environment variable now take effect.** An `oic.*` key that
`system.properties` does not hold used to be ignored when it was given as `-Dfess.system.<key>` or
`FESS_SYSTEM_<KEY>`, although the General screen showed such a value as in effect. Only `oic.default.groups` and
`oic.default.roles` were read that way. Every `oic.*` key is now read in this order:

1. the value in `system.properties`, even an empty one;
2. a `-Dfess.system.<key>` option with a value;
3. the `FESS_SYSTEM_<KEY>` environment variable (an empty variable counts as not set);
4. a `-Dfess.system.<key>=` option with nothing after the `=`, which gives an empty value;
5. the default.

Before upgrading, check the JVM options and the environment of the server for `oic.*` values you do not intend to
use, in particular:

* `oic.pkce=false` turns PKCE off, and `oic.jwks.uri` turns back-channel logout on.
* An empty option such as `-Dfess.system.oic.token.server.url=` (as a compose file writes for an unset variable) now
  replaces the default with an empty value, unless `system.properties` holds the key or the variable is set.
* A value in `system.properties` still wins, including one that an earlier save of the General screen wrote there
  (it writes the fields it shows with a value, defaults such as the Google endpoints included). To use the option or
  the variable instead, remove the line from the file.

**A login is refused when a value of the `groups` claim contains a control or format character.** Such a login used
to succeed, with the value kept as a group name. A control character (a line break, a TAB, `U+0085`, and the like, or
`U+2028` / `U+2029`) or an invisible format character (Unicode category `Cf`, except `U+200C` and `U+200D`) in any
value now refuses the whole login, with one warning that names the position of the value and the character code, not
the value. Correct the group name, or the claim mapping, at the provider.
