CXX      ?= g++
CXXFLAGS ?= -std=c++20 -O2 -fPIC -fvisibility=hidden -fno-exceptions -fno-rtti \
            -Wall -Wextra -Werror -Isrc
LDLIBS   ?= -ldl

SRC  := $(wildcard src/*.cpp src/crypto/*.cpp)
OBJ  := $(SRC:src/%.cpp=build/obj/%.o)
POBJ := $(SRC:src/%.cpp=build/probe/%.o)
DEP  := $(OBJ:.o=.d) $(POBJ:.o=.d)

all: be_emu.so

be_emu.so: $(OBJ)
	$(CXX) -shared -o $@ $^ $(LDLIBS)

probe: be_emu_probe.so

be_emu_probe.so: $(POBJ)
	$(CXX) -shared -o $@ $^ $(LDLIBS)

build/obj/%.o: src/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -MMD -MP -c -o $@ $<

build/probe/%.o: src/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -DBE_TCP_DEFAULT='"127.0.0.1:47660"' -MMD -MP -c -o $@ $<

check-exports: be_emu.so
	@nm -D --defined-only $< | awk '{print $$3}' | sort > build/exports.txt
	@if grep -vxE 'Init|GetVer' build/exports.txt; then \
		echo "unexpected exported symbols" >&2; exit 1; \
	fi
	@echo "exports: $$(tr '\n' ' ' < build/exports.txt)"

clean:
	rm -rf build be_emu.so be_emu_probe.so

-include $(DEP)
