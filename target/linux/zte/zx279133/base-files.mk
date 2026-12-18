# SPDX-License-Identifier: GPL-2.0-only

define Package/base-files/postinst
#!/bin/sh

HOST_SED="$(subst ${STAGING_DIR_HOST},$${STAGING_DIR_HOST},$(SED))"

[ -n "$${IPKG_INSTROOT}" ] && [ -f "$${IPKG_INSTROOT}/etc/apk/repositories.d/distfeeds.list" ] && {
	$${HOST_SED} '/\/targets\/zte\/zx279133\//d' \
		"$${IPKG_INSTROOT}/etc/apk/repositories.d/distfeeds.list"
}
true

endef
