# SPDX-License-Identifier: GPL-2.0-only
CC ?= gcc
LD_CC ?= $(CC)
CFLAGS ?= -O2
ENABLE_PON ?= 0
ENABLE_FWSLOT ?= 0

override CFLAGS += -std=c11 -D_GNU_SOURCE -Wall -Wextra \
	-ffunction-sections -fdata-sections \
	-DZTE_CORE_MULTICALL=1 \
	-DZTE_CORE_ENABLE_PON=$(ENABLE_PON) \
	-DZTE_CORE_ENABLE_FWSLOT=$(ENABLE_FWSLOT)
override LDFLAGS += -Wl,--gc-sections

CORE_OBJS := \
	zte_core_main.o \
	zte_core_common.o \
	npu_qos.o \
	client_limits.o \
	wan_ports.o \
	oaf_db.o \
	sqm_hist.o \
	sqm_ctl.o \
	sqm-npu-autorate.o \
	cpupin.o

LIBS :=

ifeq ($(ENABLE_PON),1)
CORE_OBJS += \
	pon_calibrate.o \
	pon_uci_cfg.o \
	pon_omci_mib.o \
	pon_omci_flow.o \
	pon_epon_oam.o \
	pon_main.o \
	pon_ux3326s_fttr.o \
	pon_shm.o \
	pon_ponctl.o
LIBS += -lm
endif

ifeq ($(ENABLE_FWSLOT),1)
CORE_OBJS += zte-fwslot.o
endif

all: zte-core

zte-core: $(CORE_OBJS)
	$(LD_CC) $(LDFLAGS) -o $@ $(CORE_OBJS) $(LIBS)

%.o: %.c zte_core.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c -o $@ $<

sqm-npu-autorate.o: sqm_ext/sqm-npu-autorate.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c -o $@ $<

pon_uci_cfg.o: pon_ext/uci_cfg.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -Ipon_ext -c -o $@ $<

pon_omci_mib.o: pon_ext/omci_mib.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -Ipon_ext -c -o $@ $<

pon_omci_flow.o: pon_ext/omci_flow.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -Ipon_ext -c -o $@ $<

pon_epon_oam.o: pon_ext/epon_oam.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -Ipon_ext -c -o $@ $<

pon_main.o: pon_ext/main.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -Ipon_ext -c -o $@ $<

pon_ux3326s_fttr.o: pon_ext/ux3326s_fttr.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -Ipon_ext -c -o $@ $<

pon_shm.o: pon_ext/pon_shm.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -Ipon_ext -c -o $@ $<

pon_ponctl.o: pon_ext/ponctl.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -Ipon_ext -c -o $@ $<

pon_calibrate.o: pon_calibrate.c zte_core.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -Ipon_ext -c -o $@ $<

zte-fwslot.o: fwslot_ext/zte-fwslot.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c -o $@ $<

clean:
	rm -f *.o zte-core

.PHONY: all clean
