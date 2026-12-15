BPF_DIR   = bpf
SRC_DIR   = src
INC_DIR   = include
BUILD_DIR = build
WEB_SRC_DIR = web/src

APP = $(BUILD_DIR)/pdm_sdk

CC = gcc
CLANG = clang

# --------------------------------------------------------------------
# CivetWeb (qualified static library)
# --------------------------------------------------------------------

CIVETWEB_DIR = web/qualification/civetweb
CIVETWEB_INCLUDE = $(CIVETWEB_DIR)/include
CIVETWEB_LIB = $(CIVETWEB_DIR)/build-pdm-final/src/libcivetweb.a

# --------------------------------------------------------------------
# Userspace compilation
# --------------------------------------------------------------------

CPPFLAGS += \
	-I$(INC_DIR) \
	-I$(BPF_DIR) \
	-I$(WEB_SRC_DIR) \
	-I$(CIVETWEB_INCLUDE)

CFLAGS += \
	-pthread \
	$(shell pkg-config --cflags libxml-2.0)

BPF_CFLAGS = \
	-O2 \
	-g \
	-target bpf \
	-D__TARGET_ARCH_x86 \
	-I$(BPF_DIR) \
	-I$(INC_DIR)

LDFLAGS += -pthread

LDLIBS += \
	$(CIVETWEB_LIB) \
	-lbpf \
	-lelf \
	-lz \
	$(shell pkg-config --libs libxml-2.0) \
	-lssl \
	-lcrypto \
	-ldl \
	-pthread

SRC_FILES := \
	$(wildcard $(SRC_DIR)/*.c) \
	$(wildcard $(WEB_SRC_DIR)/*.c)

# --------------------------------------------------------------------
# BPF Sources
# --------------------------------------------------------------------

BPF_SRC_FILES  := $(wildcard $(BPF_DIR)/*.bpf.c)
BPF_OBJ_FILES  := $(BPF_SRC_FILES:.bpf.c=.bpf.o)
BPF_SKEL_FILES := $(BPF_SRC_FILES:.bpf.c=.skel.h)

all: $(APP)

# --------------------------------------------------------------------
# Generate vmlinux.h
# --------------------------------------------------------------------

$(BPF_DIR)/vmlinux.h:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@

# --------------------------------------------------------------------
# Compile every *.bpf.c
# --------------------------------------------------------------------

%.bpf.o: %.bpf.c $(BPF_DIR)/vmlinux.h
	$(CLANG) $(BPF_CFLAGS) \
	-c $< -o $@

# --------------------------------------------------------------------
# Generate skeleton for every BPF object
# --------------------------------------------------------------------

%.skel.h: %.bpf.o
	bpftool gen skeleton $< > $@

# --------------------------------------------------------------------
# Build Userspace SDK
# --------------------------------------------------------------------

$(APP): $(SRC_FILES) $(BPF_SKEL_FILES) $(CIVETWEB_LIB)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(SRC_FILES) \
		$(LDFLAGS) $(LDLIBS)

# --------------------------------------------------------------------
# Cleanup
# --------------------------------------------------------------------

clean:
	rm -rf $(BUILD_DIR)
	rm -f $(BPF_DIR)/*.bpf.o
	rm -f $(BPF_DIR)/*.skel.h

.PHONY: all clean
