CC ?= gcc
CFLAGS ?= -O2 -g
override CFLAGS += -std=c11 -D_GNU_SOURCE -Wall -Wextra -Wshadow -Wformat=2

POND_OBJS := uci_cfg.o omci_mib.o omci_flow.o epon_oam.o ux3326s_fttr.o pon_shm.o main.o
PONCTL_OBJS := uci_cfg.o ux3326s_fttr.o ponctl.o

all: zte-pond zte-ponctl

zte-pond: $(POND_OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(POND_OBJS) -lm

zte-ponctl: $(PONCTL_OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(PONCTL_OBJS) -lm

%.o: %.c zte_pond.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c -o $@ $<

clean:
	rm -f *.o zte-pond zte-ponctl

.PHONY: all clean
