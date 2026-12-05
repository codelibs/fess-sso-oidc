# Upgrading

Notes for moving an existing installation of this plugin to a newer release.

## Upgrading to 15.10

**A login is refused when a value of the `groups` claim contains a control or format character.** Such a login used
to succeed, with the value kept as a group name. A control character (a line break, a TAB, `U+0085`, and the like, or
`U+2028` / `U+2029`) or an invisible format character (Unicode category `Cf`, except `U+200C` and `U+200D`) in any
value now refuses the whole login, with one warning that names the position of the value and the character code, not
the value. Correct the group name, or the claim mapping, at the provider.
