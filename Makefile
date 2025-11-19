# KyFrog-1024-1103-Paranoid - Makefile
# Layout:
#   include/kyfrog_paranoid.hpp
#   include/kyfrog_paranoid_params.hpp
#   src/kyfrog_paranoid_core.cpp
#   src/kyfrog_paranoid_main.cpp
#   build/ (objs)
#   bin/kyfrog (binary)

CXX      := clang++
CXXFLAGS := -std=c++23 -Ofast -march=native -mtune=native -flto \
            -Wall -Wextra -Wpedantic -Iinclude -DNDEBUG
LDFLAGS  := -flto -fuse-ld=lld
LDLIBS   := -lsodium -lcrypto -lssl -lgmp -lgmpxx

SRC_DIR   := src
BUILD_DIR := build
BIN_DIR   := bin

SRCS := \
    $(SRC_DIR)/kyfrog_paranoid_core.cpp \
    $(SRC_DIR)/kyfrog_paranoid_main.cpp

OBJS := \
    $(BUILD_DIR)/kyfrog_paranoid_core.o \
    $(BUILD_DIR)/kyfrog_paranoid_main.o

TARGET := $(BIN_DIR)/kyfrog

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(OBJS) | $(BIN_DIR)
	$(CXX) $(CXXFLAGS) $(OBJS) -o $@ $(LDFLAGS) $(LDLIBS)

$(BUILD_DIR)/%.o: $(SRC_DIR)/%.cpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BIN_DIR):
	mkdir -p $(BIN_DIR)

clean:
	rm -rf $(BUILD_DIR) $(BIN_DIR)
