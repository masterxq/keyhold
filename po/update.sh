#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Brings the messages of the sources into po/*.po. With --check it only fails when a message has no translation.
set -e
cd "$(dirname "$0")/.."
new=$(mktemp)
trap 'rm -f "$new" "$new".*' EXIT
xgettext --from-code=UTF-8 --add-comments=TRANSLATORS --no-location -k_ -o "$new" src/pam/pam_keyhold.c
xgettext --from-code=UTF-8 --no-location --language=JavaScript -k -ki18nd:2 -ki18ndp:2,3 -ki18ndc:2c,3 -j -o "$new" \
	src/qml/*.qml data/initialstart/contents/ui/*.qml $(find demo -name '*.qml' 2>/dev/null)
for po in po/*.po; do
	msgmerge -q --no-fuzzy-matching --no-wrap "$po" "$new" -o "$new.merged"
	if [ "$1" = --check ]; then
		missing=$(msgattrib --untranslated --no-obsolete "$new.merged" | grep -c '^msgid "..*' || true)
		[ "$missing" = 0 ] || { echo "$po: $missing messages without translation" >&2; exit 1; }
	else
		msgattrib --no-obsolete --no-wrap "$new.merged" -o "$po"
	fi
done
