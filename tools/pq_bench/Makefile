# Build libpqbench.so, the C core of the SeedSigner post-quantum signature benchmark.
#
#   make                      native build (host, or directly on a Raspberry Pi)
#   make CROSS=arm-linux-gnueabihf- TARGET=pi0
#                             cross build for Pi Zero / Pi Zero W (ARM1176JZF-S, ARMv6 + VFPv2)
#   make TARGET=pi02w         Pi Zero 2 W (Cortex-A53, 32-bit userland)
#   make clean
#
# The library only depends on libc (and libdl); OpenSSL's libcrypto is optional
# and loaded at runtime when the "openssl" SHA-256 backend is selected.

CROSS   ?=
CC      := $(CROSS)gcc
TARGET  ?= native
OUT     ?= build/$(TARGET)
LIB     := $(OUT)/libpqbench.so

ifeq ($(TARGET),pi0)
  ARCH_FLAGS := -mcpu=arm1176jzf-s -mfpu=vfp -mfloat-abi=hard -marm
else ifeq ($(TARGET),pi02w)
  ARCH_FLAGS := -mcpu=cortex-a53 -mfpu=neon-fp-armv8 -mfloat-abi=hard
else
  ARCH_FLAGS :=
endif

CFLAGS  ?= -O2
CFLAGS  += $(ARCH_FLAGS) -std=gnu11 -fPIC -fvisibility=hidden -Wall -Wextra \
           -Wno-unused-parameter -Wno-unused-function -Wno-sign-compare \
           -Wno-missing-field-initializers -Wno-vla
CPPFLAGS += -Icsrc -Icsrc/compat -Icsrc/shrincs
LDFLAGS += -shared -Wl,--no-undefined
LDLIBS  += -ldl -lm

SRCS := \
	csrc/pq_hash.c \
	csrc/pqbench.c \
	csrc/shrincs_l.c \
	csrc/shrincs_b.c \
	csrc/slh_dsa/sha2_256.c \
	csrc/slh_dsa/sha2_512.c \
	csrc/slh_dsa/slh_dsa.c \
	csrc/slh_dsa/slh_sha2.c \
	csrc/xmss/fips202.c \
	csrc/xmss/hash.c \
	csrc/xmss/hash_address.c \
	csrc/xmss/params.c \
	csrc/xmss/randombytes.c \
	csrc/xmss/utils.c \
	csrc/xmss/wots.c \
	csrc/xmss/xmss_commons.c \
	csrc/xmss/xmss_core.c

OBJS := $(patsubst csrc/%.c,$(OUT)/obj/%.o,$(SRCS))

all: $(LIB)

$(LIB): $(OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(OUT)/obj/%.o: csrc/%.c $(wildcard csrc/*.h csrc/*/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

# The SHRINCS units #include the vendored SHRINCS sources.
$(OUT)/obj/shrincs_l.o $(OUT)/obj/shrincs_b.o: $(wildcard csrc/shrincs/*.c)

clean:
	rm -rf build

.PHONY: all clean
