// SPDX-License-Identifier: GPL-2.0-only
//! ITU-T G.988 OMCI action/result codes and Managed Entity specification table.

#![allow(dead_code)]

pub const OMCI_ACT_CREATE: u8 = 4;
pub const OMCI_ACT_DELETE: u8 = 6;
pub const OMCI_ACT_SET: u8 = 8;
pub const OMCI_ACT_GET: u8 = 9;
pub const OMCI_ACT_GET_ALL_ALARMS: u8 = 11;
pub const OMCI_ACT_GET_ALL_ALARMS_NEXT: u8 = 12;
pub const OMCI_ACT_MIB_UPLOAD: u8 = 13;
pub const OMCI_ACT_MIB_UPLOAD_NEXT: u8 = 14;
pub const OMCI_ACT_MIB_RESET: u8 = 15;
pub const OMCI_ACT_ALARM: u8 = 16;
pub const OMCI_ACT_AVC: u8 = 17;
pub const OMCI_ACT_TEST: u8 = 18;
pub const OMCI_ACT_START_SW_DL: u8 = 19;
pub const OMCI_ACT_DL_SECTION: u8 = 20;
pub const OMCI_ACT_END_SW_DL: u8 = 21;
pub const OMCI_ACT_ACTIVATE_SW: u8 = 22;
pub const OMCI_ACT_COMMIT_SW: u8 = 23;
pub const OMCI_ACT_SYNC_TIME: u8 = 24;
pub const OMCI_ACT_REBOOT: u8 = 25;
pub const OMCI_ACT_GET_NEXT: u8 = 26;
pub const OMCI_ACT_TEST_RESULT: u8 = 27;
pub const OMCI_ACT_GET_CURRENT_DATA: u8 = 28;
pub const OMCI_ACT_SET_TABLE: u8 = 29;

pub const OMCI_RES_SUCCESS: u8 = 0x00;
pub const OMCI_RES_PROC_ERROR: u8 = 0x01;
pub const OMCI_RES_NOT_SUPPORTED: u8 = 0x02;
pub const OMCI_RES_PARAM_ERROR: u8 = 0x03;
pub const OMCI_RES_UNKNOWN_ME: u8 = 0x04;
pub const OMCI_RES_UNKNOWN_INST: u8 = 0x05;
pub const OMCI_RES_INST_EXISTS: u8 = 0x07;
pub const OMCI_RES_ATTR_FAILED: u8 = 0x09;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeOrigin {
    Onu,
    Olt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreateSrc {
    None,
    Req,
    Opt,
}

#[derive(Clone, Copy, Debug)]
pub struct AttrSpec {
    pub index: u8,
    pub length: u8,
    pub writable: bool,
    pub is_table: bool,
    pub upload: bool,
    pub create: CreateSrc,
    pub create_offset: u8,
    pub def_val: [u8; 4],
    pub def_len: u8,
}

#[derive(Clone, Copy, Debug)]
pub struct MeSpec {
    pub class_id: u16,
    pub origin: MeOrigin,
    pub actions: u32,
    pub attrs: &'static [AttrSpec],
}

const fn act_bit(a: u8) -> u32 {
    1u32 << a
}

const ACTS_GET: u32 = act_bit(OMCI_ACT_GET);
const ACTS_ONU_RW: u32 = act_bit(OMCI_ACT_GET) | act_bit(OMCI_ACT_SET);
const ACTS_OLT_RW: u32 = act_bit(OMCI_ACT_CREATE)
    | act_bit(OMCI_ACT_DELETE)
    | act_bit(OMCI_ACT_GET)
    | act_bit(OMCI_ACT_SET);
const ACTS_OLT_TBL: u32 =
    ACTS_OLT_RW | act_bit(OMCI_ACT_GET_NEXT) | act_bit(OMCI_ACT_SET_TABLE);
const ACTS_PM: u32 = ACTS_OLT_RW | act_bit(OMCI_ACT_GET_CURRENT_DATA);

const fn a_ro(i: u8, l: u8) -> AttrSpec {
    AttrSpec {
        index: i,
        length: l,
        writable: false,
        is_table: false,
        upload: true,
        create: CreateSrc::None,
        create_offset: 0,
        def_val: [0; 4],
        def_len: 0,
    }
}

const fn a_rw(i: u8, l: u8) -> AttrSpec {
    AttrSpec {
        index: i,
        length: l,
        writable: true,
        is_table: false,
        upload: true,
        create: CreateSrc::None,
        create_offset: 0,
        def_val: [0; 4],
        def_len: 0,
    }
}

const fn a_rw_req(i: u8, l: u8, off: u8) -> AttrSpec {
    AttrSpec {
        index: i,
        length: l,
        writable: true,
        is_table: false,
        upload: true,
        create: CreateSrc::Req,
        create_offset: off,
        def_val: [0; 4],
        def_len: 0,
    }
}

const fn a_ro_req(i: u8, l: u8, off: u8) -> AttrSpec {
    AttrSpec {
        index: i,
        length: l,
        writable: false,
        is_table: false,
        upload: true,
        create: CreateSrc::Req,
        create_offset: off,
        def_val: [0; 4],
        def_len: 0,
    }
}

const fn a_rw_opt(i: u8, l: u8, off: u8) -> AttrSpec {
    AttrSpec {
        index: i,
        length: l,
        writable: true,
        is_table: false,
        upload: true,
        create: CreateSrc::Opt,
        create_offset: off,
        def_val: [0; 4],
        def_len: 0,
    }
}

const fn a_ro_def2(i: u8, b0: u8, b1: u8) -> AttrSpec {
    AttrSpec {
        index: i,
        length: 2,
        writable: false,
        is_table: false,
        upload: true,
        create: CreateSrc::None,
        create_offset: 0,
        def_val: [b0, b1, 0, 0],
        def_len: 2,
    }
}

const fn a_rw_def2(i: u8, b0: u8, b1: u8) -> AttrSpec {
    AttrSpec {
        index: i,
        length: 2,
        writable: true,
        is_table: false,
        upload: true,
        create: CreateSrc::None,
        create_offset: 0,
        def_val: [b0, b1, 0, 0],
        def_len: 2,
    }
}

const fn a_ro_def1(i: u8, b0: u8) -> AttrSpec {
    AttrSpec {
        index: i,
        length: 1,
        writable: false,
        is_table: false,
        upload: true,
        create: CreateSrc::None,
        create_offset: 0,
        def_val: [b0, 0, 0, 0],
        def_len: 1,
    }
}

const fn a_rw_def1(i: u8, b0: u8) -> AttrSpec {
    AttrSpec {
        index: i,
        length: 1,
        writable: true,
        is_table: false,
        upload: true,
        create: CreateSrc::None,
        create_offset: 0,
        def_val: [b0, 0, 0, 0],
        def_len: 1,
    }
}

const fn a_ro_rt(i: u8, l: u8) -> AttrSpec {
    AttrSpec {
        index: i,
        length: l,
        writable: false,
        is_table: false,
        upload: false,
        create: CreateSrc::None,
        create_offset: 0,
        def_val: [0; 4],
        def_len: 0,
    }
}

const fn a_rw_noupload(i: u8, l: u8) -> AttrSpec {
    AttrSpec {
        index: i,
        length: l,
        writable: true,
        is_table: false,
        upload: false,
        create: CreateSrc::None,
        create_offset: 0,
        def_val: [0; 4],
        def_len: 0,
    }
}

const fn a_tbl_ro(i: u8, rlen: u8) -> AttrSpec {
    AttrSpec {
        index: i,
        length: rlen,
        writable: false,
        is_table: true,
        upload: false,
        create: CreateSrc::None,
        create_offset: 0,
        def_val: [0; 4],
        def_len: 0,
    }
}

const fn a_tbl_rw(i: u8, rlen: u8) -> AttrSpec {
    AttrSpec {
        index: i,
        length: rlen,
        writable: true,
        is_table: true,
        upload: false,
        create: CreateSrc::None,
        create_offset: 0,
        def_val: [0; 4],
        def_len: 0,
    }
}

pub static ME_SPECS: &[MeSpec] = &[
    MeSpec {
        class_id: 2,
        origin: MeOrigin::Onu,
        actions: ACTS_ONU_RW
            | act_bit(OMCI_ACT_MIB_UPLOAD)
            | act_bit(OMCI_ACT_MIB_UPLOAD_NEXT)
            | act_bit(OMCI_ACT_MIB_RESET)
            | act_bit(OMCI_ACT_GET_ALL_ALARMS)
            | act_bit(OMCI_ACT_GET_ALL_ALARMS_NEXT),
        attrs: &[a_rw(1, 1)],
    },
    MeSpec {
        class_id: 5,
        origin: MeOrigin::Onu,
        actions: ACTS_ONU_RW,
        attrs: &[
            a_ro(1, 1), a_rw(2, 1), a_rw(3, 1), a_rw(4, 20), a_ro(5, 20),
            a_rw(6, 1), a_rw(7, 1), a_rw(8, 1), a_rw(9, 1),
        ],
    },
    MeSpec {
        class_id: 6,
        origin: MeOrigin::Onu,
        actions: ACTS_ONU_RW,
        attrs: &[
            a_ro(1, 1), a_ro(2, 1), a_ro(3, 8), a_ro(4, 14), a_ro(5, 4), a_rw(6, 1),
            a_ro(7, 1), a_ro(8, 1), a_ro(9, 20), a_rw(10, 1), a_ro(11, 1), a_ro(12, 1),
            a_ro(13, 1), a_rw(14, 4),
        ],
    },
    MeSpec {
        class_id: 7,
        origin: MeOrigin::Onu,
        actions: ACTS_GET
            | act_bit(OMCI_ACT_REBOOT)
            | act_bit(OMCI_ACT_START_SW_DL)
            | act_bit(OMCI_ACT_DL_SECTION)
            | act_bit(OMCI_ACT_END_SW_DL)
            | act_bit(OMCI_ACT_ACTIVATE_SW)
            | act_bit(OMCI_ACT_COMMIT_SW),
        attrs: &[a_ro(1, 14), a_ro(2, 1), a_ro(3, 1), a_ro(4, 1)],
    },
    MeSpec {
        class_id: 11,
        origin: MeOrigin::Onu,
        actions: ACTS_ONU_RW,
        attrs: &[
            a_rw(1, 1), a_ro(2, 1), a_rw(3, 1), a_rw(4, 1), a_rw(5, 1), a_ro(6, 1),
            a_ro(7, 1), a_rw_def2(8, 0x05, 0xee), a_rw(9, 1), a_rw(10, 2), a_rw(11, 1),
            a_rw(12, 1), a_rw(13, 1), a_rw(14, 1), a_rw(15, 1),
        ],
    },
    MeSpec {
        class_id: 24,
        origin: MeOrigin::Olt,
        actions: ACTS_PM,
        attrs: &[
            a_ro(1, 1), a_rw_req(2, 2, 0), a_ro_rt(3, 4), a_ro_rt(4, 4), a_ro_rt(5, 4),
            a_ro_rt(6, 4), a_ro_rt(7, 4), a_ro_rt(8, 4), a_ro_rt(9, 4), a_ro_rt(10, 4),
            a_ro_rt(11, 4), a_ro_rt(12, 4), a_ro_rt(13, 4), a_ro_rt(14, 4), a_ro_rt(15, 4),
            a_ro_rt(16, 4),
        ],
    },
    MeSpec {
        class_id: 45,
        origin: MeOrigin::Olt,
        actions: ACTS_OLT_RW,
        attrs: &[
            a_rw_req(1, 1, 0), a_rw_req(2, 1, 1), a_rw_req(3, 1, 2), a_rw_req(4, 2, 3),
            a_rw_req(5, 2, 5), a_rw_req(6, 2, 7), a_rw_req(7, 2, 9), a_rw_req(8, 1, 11),
            a_rw_req(9, 1, 12), a_rw_opt(10, 4, 13),
        ],
    },
    MeSpec {
        class_id: 46,
        origin: MeOrigin::Onu,
        actions: ACTS_GET,
        attrs: &[
            a_ro_rt(1, 6), a_ro_rt(2, 2), a_ro_rt(3, 8), a_ro_rt(4, 4),
            a_ro_rt(5, 1), a_ro_rt(6, 2), a_ro_rt(7, 2), a_ro_rt(8, 2),
        ],
    },
    MeSpec {
        class_id: 47,
        origin: MeOrigin::Olt,
        actions: ACTS_OLT_RW,
        attrs: &[
            a_rw_req(1, 2, 0), a_rw_req(2, 1, 2), a_rw_req(3, 1, 3), a_rw_req(4, 2, 4),
            a_rw_req(5, 2, 6), a_rw_req(6, 2, 8), a_rw_req(7, 1, 10), a_rw_req(8, 1, 11),
            a_rw_req(9, 1, 12), a_ro(10, 6), a_rw_def2(11, 0xff, 0xff),
            a_rw_def2(12, 0xff, 0xff), a_rw_opt(13, 1, 13),
        ],
    },
    MeSpec {
        class_id: 48,
        origin: MeOrigin::Onu,
        actions: ACTS_GET,
        attrs: &[a_ro_rt(1, 24), a_ro_def1(2, 4)],
    },
    MeSpec {
        class_id: 49,
        origin: MeOrigin::Onu,
        actions: ACTS_ONU_RW | act_bit(OMCI_ACT_GET_NEXT) | act_bit(OMCI_ACT_SET_TABLE),
        attrs: &[a_tbl_rw(1, 8)],
    },
    MeSpec {
        class_id: 50,
        origin: MeOrigin::Onu,
        actions: ACTS_GET | act_bit(OMCI_ACT_GET_NEXT),
        attrs: &[a_tbl_ro(1, 8)],
    },
    MeSpec {
        class_id: 51,
        origin: MeOrigin::Olt,
        actions: ACTS_PM,
        attrs: &[a_ro(1, 1), a_rw_req(2, 2, 0), a_ro_rt(3, 4)],
    },
    MeSpec {
        class_id: 52,
        origin: MeOrigin::Olt,
        actions: ACTS_PM,
        attrs: &[
            a_ro(1, 1), a_rw_req(2, 2, 0), a_ro_rt(3, 4), a_ro_rt(4, 4),
            a_ro_rt(5, 4), a_ro_rt(6, 4), a_ro_rt(7, 4),
        ],
    },
    MeSpec {
        class_id: 79,
        origin: MeOrigin::Onu,
        actions: ACTS_ONU_RW,
        attrs: &[
            a_rw(1, 1), a_rw(2, 1), a_rw(3, 1), a_rw(4, 1), a_rw(5, 1),
            a_rw(6, 1), a_rw(7, 1), a_rw(8, 1), a_rw(9, 1), a_rw(10, 1),
        ],
    },
    MeSpec {
        class_id: 84,
        origin: MeOrigin::Olt,
        actions: ACTS_OLT_RW,
        attrs: &[a_rw_req(1, 24, 0), a_rw_req(2, 1, 24), a_rw_req(3, 1, 25)],
    },
    MeSpec {
        class_id: 89,
        origin: MeOrigin::Olt,
        actions: ACTS_PM,
        attrs: &[a_ro(1, 1), a_rw_req(2, 2, 0), a_ro_rt(3, 4)],
    },
    MeSpec {
        class_id: 130,
        origin: MeOrigin::Olt,
        actions: ACTS_OLT_RW,
        attrs: &[
            a_rw_req(1, 2, 0), a_rw_req(2, 2, 2), a_rw_req(3, 2, 4), a_rw_req(4, 2, 6),
            a_rw_req(5, 2, 8), a_rw_req(6, 2, 10), a_rw_req(7, 2, 12), a_rw_req(8, 2, 14),
            a_rw_req(9, 2, 16), a_rw_req(10, 1, 18), a_rw(11, 24), a_rw_req(12, 1, 19),
            a_rw_opt(13, 1, 20),
        ],
    },
    MeSpec {
        class_id: 131,
        origin: MeOrigin::Onu,
        actions: ACTS_ONU_RW,
        attrs: &[a_rw(1, 4), a_rw(2, 20), a_rw(3, 14), a_rw(4, 14)],
    },
    MeSpec {
        class_id: 133,
        origin: MeOrigin::Onu,
        actions: ACTS_ONU_RW,
        attrs: &[
            a_rw(1, 2), a_rw(2, 2), a_rw(4, 2), a_rw(5, 2), a_rw(6, 2), a_rw(7, 2),
            a_rw(8, 2), a_rw(9, 2), a_rw(10, 2), a_rw(11, 2), a_ro(12, 1),
        ],
    },
    MeSpec {
        class_id: 134,
        origin: MeOrigin::Onu,
        actions: ACTS_ONU_RW,
        attrs: &[
            a_rw(1, 1), a_ro(2, 6), a_rw(3, 25), a_rw(4, 4), a_rw(5, 4), a_rw(6, 4),
            a_rw(7, 4), a_rw(8, 4), a_ro(9, 4), a_ro(10, 4), a_ro(11, 4), a_ro(12, 4),
            a_ro(13, 4),
        ],
    },
    MeSpec {
        class_id: 171,
        origin: MeOrigin::Olt,
        actions: ACTS_OLT_TBL,
        attrs: &[
            a_rw_req(1, 1, 0), a_ro_def2(2, 0x00, 0x40), a_rw_def2(3, 0x81, 0x00),
            a_rw_def2(4, 0x81, 0x00), a_rw(5, 1), a_tbl_rw(6, 16), a_rw_req(7, 2, 1),
            a_rw(8, 24),
        ],
    },
    /* ME 240: Vendor LOID Auth ME (non-upload, on-demand Get/Set compatible) */
    MeSpec {
        class_id: 240,
        origin: MeOrigin::Onu,
        actions: ACTS_ONU_RW,
        attrs: &[a_ro_rt(1, 4), a_ro_rt(2, 24), a_ro_rt(3, 12), a_rw_noupload(4, 1)],
    },
    MeSpec {
        class_id: 247,
        origin: MeOrigin::Olt,
        actions: ACTS_OLT_RW,
        attrs: &[a_rw_opt(1, 2, 0), a_rw_opt(2, 2, 2)],
    },
    MeSpec {
        class_id: 256,
        origin: MeOrigin::Onu,
        actions: ACTS_ONU_RW
            | act_bit(OMCI_ACT_SYNC_TIME)
            | act_bit(OMCI_ACT_REBOOT)
            | act_bit(OMCI_ACT_TEST),
        attrs: &[
            a_ro(1, 4), a_ro(2, 14), a_ro(3, 8), a_ro(4, 1), a_ro(5, 1), a_rw(6, 1),
            a_rw(7, 1), a_ro(8, 1), a_ro(9, 1), a_ro(10, 24), a_ro(11, 12), a_rw(12, 1),
            a_ro(13, 2),
        ],
    },
    MeSpec {
        class_id: 257,
        origin: MeOrigin::Onu,
        actions: ACTS_ONU_RW,
        attrs: &[
            a_ro(1, 20), a_ro(2, 1), a_ro(3, 2), a_ro(4, 1), a_rw(5, 1), a_ro(6, 2),
            a_ro(7, 1), a_ro(8, 1), a_ro(9, 2), a_ro(10, 4), a_ro(11, 2), a_rw(12, 1),
            a_ro(13, 2), a_rw(14, 2),
        ],
    },
    MeSpec {
        class_id: 262,
        origin: MeOrigin::Onu,
        actions: ACTS_ONU_RW,
        attrs: &[a_rw_def2(1, 0xff, 0xff), a_ro_def1(2, 1), a_rw(3, 1)],
    },
    MeSpec {
        class_id: 263,
        origin: MeOrigin::Onu,
        actions: ACTS_ONU_RW | act_bit(OMCI_ACT_TEST),
        attrs: &[
            a_ro(1, 1), a_ro(2, 2), a_rw(3, 2), a_ro(4, 1), a_ro(5, 1), a_rw(6, 1),
            a_rw(7, 1), a_rw(8, 1), a_rw(9, 1), a_ro(10, 2), a_rw(11, 1), a_rw(12, 1),
            a_ro(13, 2), a_ro(14, 2), a_rw(15, 1), a_rw(16, 1),
        ],
    },
    MeSpec {
        class_id: 264,
        origin: MeOrigin::Onu,
        actions: ACTS_ONU_RW,
        attrs: &[a_ro(1, 2), a_rw(2, 1), a_rw(3, 1), a_rw(4, 2), a_rw(5, 2)],
    },
    MeSpec {
        class_id: 266,
        origin: MeOrigin::Olt,
        actions: ACTS_OLT_RW,
        attrs: &[
            a_rw_req(1, 2, 0), a_rw_req(2, 1, 2), a_rw_req(3, 2, 3), a_rw_req(4, 2, 5),
            a_ro(5, 1), a_ro(6, 1), a_rw_req(7, 2, 7), a_rw(8, 1),
        ],
    },
    MeSpec {
        class_id: 267,
        origin: MeOrigin::Olt,
        actions: ACTS_PM,
        attrs: &[
            a_ro(1, 1), a_rw_req(2, 2, 0), a_ro_rt(3, 4), a_ro_rt(4, 4), a_ro_rt(5, 8),
            a_ro_rt(6, 8), a_ro_rt(7, 8), a_ro_rt(8, 4), a_ro_rt(9, 8),
        ],
    },
    MeSpec {
        class_id: 268,
        origin: MeOrigin::Olt,
        actions: ACTS_OLT_RW,
        attrs: &[
            a_rw_req(1, 2, 0), a_rw_req(2, 2, 2), a_rw_req(3, 1, 4), a_rw_req(4, 2, 5),
            a_rw_req(5, 2, 7), a_ro(6, 1), a_rw_req(7, 2, 9), a_ro(8, 1),
            a_rw_opt(9, 2, 11), a_rw_opt(10, 1, 13),
        ],
    },
    MeSpec {
        class_id: 272,
        origin: MeOrigin::Olt,
        actions: ACTS_OLT_RW,
        attrs: &[a_rw_req(1, 2, 0)],
    },
    MeSpec {
        class_id: 273,
        origin: MeOrigin::Olt,
        actions: ACTS_OLT_RW,
        attrs: &[
            a_rw_req(1, 4, 0), a_rw_req(2, 4, 4), a_rw_req(3, 4, 8), a_rw_req(4, 4, 12),
            a_rw_req(5, 4, 16), a_rw_req(6, 4, 20), a_rw_req(7, 4, 24),
        ],
    },
    MeSpec {
        class_id: 274,
        origin: MeOrigin::Olt,
        actions: ACTS_OLT_RW,
        attrs: &[
            a_rw_req(1, 4, 0), a_rw_req(2, 4, 4), a_rw_req(3, 4, 8), a_rw_req(4, 4, 12),
            a_rw_req(5, 4, 16), a_rw_req(6, 4, 20), a_rw_req(7, 4, 24),
        ],
    },
    MeSpec {
        class_id: 276,
        origin: MeOrigin::Olt,
        actions: ACTS_PM,
        attrs: &[a_ro(1, 1), a_rw_req(2, 2, 0), a_ro_rt(3, 4)],
    },
    MeSpec {
        class_id: 277,
        origin: MeOrigin::Onu,
        actions: ACTS_ONU_RW,
        attrs: &[
            a_ro(1, 1), a_ro_def2(2, 0xff, 0xff), a_rw_def2(3, 0x00, 0x04),
            a_rw(6, 4), a_rw(7, 2), a_rw_def1(8, 1), a_rw(9, 2), a_rw(10, 4),
            a_rw_def2(11, 0xff, 0xff), a_rw(12, 2),
        ],
    },
    MeSpec {
        class_id: 278,
        origin: MeOrigin::Onu,
        actions: ACTS_ONU_RW,
        attrs: &[a_rw(1, 2), a_ro(2, 2), a_rw_def1(3, 1), a_rw(4, 1)],
    },
    MeSpec {
        class_id: 280,
        origin: MeOrigin::Olt,
        actions: ACTS_OLT_RW,
        attrs: &[
            a_rw_req(1, 4, 0), a_rw_req(2, 4, 4), a_rw_req(3, 4, 8), a_rw_req(4, 4, 12),
            a_rw_req(5, 1, 16), a_rw_req(6, 1, 17), a_rw_req(7, 1, 18), a_ro_req(8, 1, 19),
        ],
    },
    MeSpec {
        class_id: 281,
        origin: MeOrigin::Olt,
        actions: ACTS_OLT_TBL,
        attrs: &[
            a_rw_req(1, 2, 0), a_rw_req(2, 1, 2), a_rw_req(3, 2, 3), a_rw_req(4, 2, 5),
            a_ro(5, 1), a_ro(6, 1), a_rw_req(7, 2, 7), a_rw_opt(8, 1, 9),
            a_tbl_rw(9, 12), a_tbl_rw(10, 24),
        ],
    },
    MeSpec {
        class_id: 287,
        origin: MeOrigin::Onu,
        actions: ACTS_GET | act_bit(OMCI_ACT_GET_NEXT),
        attrs: &[a_tbl_ro(1, 2), a_tbl_ro(2, 1)],
    },
    MeSpec {
        class_id: 290,
        origin: MeOrigin::Onu,
        actions: ACTS_ONU_RW,
        attrs: &[
            a_rw(1, 1), a_ro(2, 1), a_rw(3, 1), a_rw(4, 1), a_rw(5, 2), a_rw(6, 2),
            a_rw(7, 2),
        ],
    },
    MeSpec {
        class_id: 296,
        origin: MeOrigin::Olt,
        actions: ACTS_PM,
        attrs: &[
            a_ro(1, 1), a_rw_req(2, 2, 0), a_ro_rt(3, 4), a_ro_rt(4, 4), a_ro_rt(5, 4),
            a_ro_rt(6, 4), a_ro_rt(7, 4), a_ro_rt(8, 4), a_ro_rt(9, 4), a_ro_rt(10, 4),
        ],
    },
    MeSpec {
        class_id: 309,
        origin: MeOrigin::Olt,
        actions: ACTS_OLT_TBL,
        attrs: &[
            a_rw_req(1, 1, 0), a_rw_req(2, 1, 1), a_rw_req(3, 1, 2), a_rw_req(4, 2, 3),
            a_rw_req(5, 1, 5), a_rw_req(6, 4, 6), a_tbl_rw(7, 24), a_tbl_rw(8, 24),
            a_tbl_ro(9, 10), a_rw_opt(10, 1, 10), a_rw_opt(11, 4, 11), a_rw_opt(12, 4, 15),
            a_rw_opt(13, 4, 19), a_rw(14, 4), a_rw(15, 1), a_rw_opt(16, 3, 23),
        ],
    },
    MeSpec {
        class_id: 310,
        origin: MeOrigin::Olt,
        actions: ACTS_OLT_TBL,
        attrs: &[
            a_rw_req(1, 1, 0), a_rw_req(2, 2, 1), a_rw_opt(3, 2, 3), a_rw_opt(4, 4, 5),
            a_rw_opt(5, 1, 9), a_tbl_rw(6, 20), a_tbl_rw(7, 22),
        ],
    },
    MeSpec {
        class_id: 311,
        origin: MeOrigin::Olt,
        actions: ACTS_OLT_RW | act_bit(OMCI_ACT_GET_NEXT),
        attrs: &[
            a_rw_req(1, 1, 0), a_ro(2, 4), a_ro(3, 4), a_ro(4, 4),
            a_tbl_ro(5, 24), a_tbl_ro(6, 58),
        ],
    },
    MeSpec {
        class_id: 312,
        origin: MeOrigin::Olt,
        actions: ACTS_PM,
        attrs: &[
            a_ro(1, 1), a_rw_req(2, 2, 0), a_ro_rt(3, 4), a_ro_rt(4, 4),
            a_ro_rt(5, 4), a_ro_rt(6, 4), a_ro_rt(7, 2),
        ],
    },
    MeSpec {
        class_id: 321,
        origin: MeOrigin::Olt,
        actions: ACTS_PM,
        attrs: &[
            a_ro(1, 1), a_rw_req(2, 2, 0), a_ro_rt(3, 4), a_ro_rt(4, 4), a_ro_rt(5, 4),
            a_ro_rt(6, 4), a_ro_rt(7, 4), a_ro_rt(8, 4), a_ro_rt(9, 4), a_ro_rt(10, 4),
            a_ro_rt(11, 4), a_ro_rt(12, 4), a_ro_rt(13, 4), a_ro_rt(14, 4),
        ],
    },
    MeSpec {
        class_id: 322,
        origin: MeOrigin::Olt,
        actions: ACTS_PM,
        attrs: &[
            a_ro(1, 1), a_rw_req(2, 2, 0), a_ro_rt(3, 4), a_ro_rt(4, 4), a_ro_rt(5, 4),
            a_ro_rt(6, 4), a_ro_rt(7, 4), a_ro_rt(8, 4), a_ro_rt(9, 4), a_ro_rt(10, 4),
            a_ro_rt(11, 4), a_ro_rt(12, 4), a_ro_rt(13, 4), a_ro_rt(14, 4),
        ],
    },
    MeSpec {
        class_id: 329,
        origin: MeOrigin::Onu,
        actions: ACTS_ONU_RW,
        attrs: &[a_rw(1, 1), a_ro(2, 1), a_rw(3, 25), a_rw_def2(4, 0xff, 0xff), a_ro(5, 2)],
    },
    MeSpec {
        class_id: 332,
        origin: MeOrigin::Onu,
        actions: ACTS_ONU_RW | act_bit(OMCI_ACT_GET_NEXT),
        attrs: &[
            a_rw(1, 16), a_tbl_rw(2, 17), a_rw(3, 1), a_ro_def1(4, 1),
            a_tbl_ro(5, 16), a_tbl_ro(6, 16), a_tbl_rw(7, 17), a_rw(8, 1),
            a_ro(9, 1), a_ro(10, 16), a_tbl_rw(11, 18), a_ro_def2(12, 0x00, 0x80),
        ],
    },
    MeSpec {
        class_id: 334,
        origin: MeOrigin::Olt,
        actions: ACTS_PM,
        attrs: &[
            a_ro(1, 1), a_rw_req(2, 16, 0), a_ro_rt(3, 4), a_ro_rt(4, 4), a_ro_rt(5, 4),
            a_ro_rt(6, 4), a_ro_rt(7, 4), a_ro_rt(8, 4), a_ro_rt(9, 4), a_ro_rt(10, 4),
            a_ro_rt(11, 4), a_ro_rt(12, 4), a_ro_rt(13, 4), a_ro_rt(14, 4), a_ro_rt(15, 4),
            a_ro_rt(16, 4),
        ],
    },
    MeSpec {
        class_id: 341,
        origin: MeOrigin::Olt,
        actions: ACTS_PM,
        attrs: &[
            a_ro(1, 1), a_rw_req(2, 2, 0), a_ro_rt(3, 4), a_ro_rt(4, 4),
            a_ro_rt(5, 8), a_ro_rt(6, 8), a_ro_rt(7, 4),
        ],
    },
    MeSpec {
        class_id: 344,
        origin: MeOrigin::Olt,
        actions: ACTS_PM,
        attrs: &[
            a_ro(1, 1), a_rw_req(2, 2, 0), a_ro_rt(3, 4), a_ro_rt(4, 4), a_ro_rt(5, 4),
            a_ro_rt(6, 4), a_ro_rt(7, 4), a_ro_rt(8, 4), a_ro_rt(9, 4), a_ro_rt(10, 4),
            a_ro_rt(11, 4), a_ro_rt(12, 4),
        ],
    },
    MeSpec {
        class_id: 345,
        origin: MeOrigin::Olt,
        actions: ACTS_PM,
        attrs: &[
            a_ro(1, 1), a_rw_req(2, 2, 0), a_ro_rt(3, 4), a_ro_rt(4, 4), a_ro_rt(5, 4),
            a_ro_rt(6, 4), a_ro_rt(7, 4), a_ro_rt(8, 4), a_ro_rt(9, 4), a_ro_rt(10, 4),
            a_ro_rt(11, 4), a_ro_rt(12, 4), a_ro_rt(13, 4), a_ro_rt(14, 4),
        ],
    },
    MeSpec {
        class_id: 346,
        origin: MeOrigin::Olt,
        actions: ACTS_PM,
        attrs: &[
            a_ro(1, 1), a_rw_req(2, 2, 0), a_ro_rt(3, 4), a_ro_rt(4, 4),
            a_ro_rt(5, 4), a_ro_rt(6, 4), a_ro_rt(7, 4),
        ],
    },
    MeSpec {
        class_id: 351,
        origin: MeOrigin::Olt,
        actions: ACTS_PM,
        attrs: &[a_ro(1, 1), a_rw_req(2, 2, 0)],
    },
    MeSpec {
        class_id: 426,
        origin: MeOrigin::Olt,
        actions: ACTS_PM,
        attrs: &[
            a_ro(1, 1), a_rw_req(2, 16, 0), a_ro_rt(3, 8), a_ro_rt(4, 8), a_ro_rt(5, 8),
            a_ro_rt(6, 8), a_ro_rt(7, 8), a_ro_rt(8, 8), a_ro_rt(9, 8), a_ro_rt(10, 8),
            a_ro_rt(11, 8), a_ro_rt(12, 8), a_ro_rt(13, 8), a_ro_rt(14, 8), a_ro_rt(15, 8),
            a_ro_rt(16, 8),
        ],
    },
    MeSpec {
        class_id: 453,
        origin: MeOrigin::Olt,
        actions: ACTS_PM,
        attrs: &[
            a_ro(1, 1), a_rw_req(2, 2, 0), a_ro_rt(3, 8), a_ro_rt(4, 8),
            a_ro_rt(5, 8), a_ro_rt(6, 8), a_ro_rt(7, 2),
        ],
    },
    /* ME 65305: Vendor Extended LOID Auth (non-upload, on-demand Get/Set compatible) */
    MeSpec {
        class_id: 65305,
        origin: MeOrigin::Onu,
        actions: ACTS_ONU_RW,
        attrs: &[a_ro_rt(1, 4), a_ro_rt(2, 24), a_ro_rt(3, 12), a_rw_noupload(4, 1)],
    },
    MeSpec {
        class_id: 65529,
        origin: MeOrigin::Onu,
        actions: ACTS_ONU_RW,
        attrs: &[a_ro(1, 4), a_ro(2, 1), a_ro(3, 1), a_rw(4, 1)],
    },
    MeSpec {
        class_id: 65530,
        origin: MeOrigin::Onu,
        actions: ACTS_ONU_RW,
        attrs: &[a_ro(1, 4), a_ro(2, 24), a_ro(3, 12), a_rw(4, 1)],
    },
];

pub fn find_me_spec(class_id: u16) -> Option<&'static MeSpec> {
    ME_SPECS.iter().find(|s| s.class_id == class_id)
}

#[inline]
pub fn attr_bit(idx: u8) -> u16 {
    if !(1..=16).contains(&idx) {
        return 0;
    }
    0x8000u16 >> (idx - 1)
}
