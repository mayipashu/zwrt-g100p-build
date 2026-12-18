// SPDX-License-Identifier: GPL-2.0-only
//! ZOAF v2 binary database, custom_oaf.cfg override parser, Chinese app catalog,
//! and O(1)/compact flat storage lookup engine.

pub mod binary;
pub mod custom;

pub use binary::{
    cat_name, lookup_builtin_hw_app, match_cat_alias, parse_target_name,
    sanitize_app_display_name, split_cat_and_app, target_id_default_cat,
    target_id_to_nftset_stem, target_id_to_str, valid_ascii_token, valid_domain_bytes,
    valid_port_pair, valid_utf8_label, wildcard_match, BuiltinHwApp, CompactAppMeta,
    CompactDomainRule, CompactSigRule, DictPred, MatchResult, OafError, StrSpan, ZoafDb,
    BUILTIN_HW_APPS, CAT_NAMES, ZOAF_HDR_LEN, ZOAF_MAGIC, ZOAF_MAX_PAYLOAD, ZOAF_MAX_RECORDS,
    ZTE_OAF_MAX_DICT_BYTES, ZTE_OAF_MAX_DOMAINS, ZTE_OAF_MAX_SIGS, ZTE_OAF_MAX_SIG_PREDS,
};
pub use custom::{
    apply_custom_oaf_to_db, build_sqm_cmds, build_sqm_cmds_with_root, normalize_custom_dict,
    normalize_custom_domain, normalize_custom_sig_host, split_oaf_subspecs, split_port_ranges,
    BuiltSqmOaf, OafAppMeta, OafCatalog, OafLoadStats, ResolvedLabel, ZTE_CUSTOM_OAF_DEFAULT_PATH,
    ZTE_OAF_DB_DEFAULT_PATH, ZTE_SQM_APPS_JSON_PATH, ZTE_SQM_APPS_MAP_PATH,
};
