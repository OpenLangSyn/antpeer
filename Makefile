CXX       = g++
CXXFLAGS  = -std=c++17 -Wall -Wextra -Werror -O2 -fPIC
INCLUDE   = -Iinclude
LIBS      = -lantheos -lmembus -lsockbus -lpthread -lrt
CRYPTO    = -lssl -lcrypto

SRC       = src/antpeer.cpp
CSRC      = src/Ed25519Utils.cpp
OBJ       = build/antpeer.o
COBJ      = build/Ed25519Utils.o
LIB       = build/libantpeer.a
SO        = build/libantpeer.so
TEST      = build/unit_test
CTEST     = build/test_ed25519

PREFIX    = /usr/local

.PHONY: all clean test install uninstall

all: $(LIB) $(SO)

build:
	mkdir -p build

build/antpeer.o: src/antpeer.cpp include/antpeer.hpp | build
	$(CXX) $(CXXFLAGS) $(INCLUDE) -c $< -o $@

build/Ed25519Utils.o: src/Ed25519Utils.cpp include/Ed25519Utils.hpp | build
	$(CXX) $(CXXFLAGS) $(INCLUDE) -c $< -o $@

$(LIB): $(OBJ) $(COBJ)
	ar rcs $@ $^

$(SO): $(OBJ) $(COBJ)
	$(CXX) -shared -o $@ $^ $(LIBS) $(CRYPTO)

$(TEST): tests/unit_test.cpp $(SO) | build
	$(CXX) $(CXXFLAGS) $(INCLUDE) tests/unit_test.cpp -o $@ -Lbuild -lantpeer $(LIBS)

$(CTEST): tests/test_ed25519.cpp $(SO) | build
	$(CXX) $(CXXFLAGS) $(INCLUDE) tests/test_ed25519.cpp -o $@ -Lbuild -lantpeer $(LIBS)

test: $(TEST) $(CTEST)
	LD_LIBRARY_PATH=build ./$(TEST)
	LD_LIBRARY_PATH=build ./$(CTEST)

install: $(LIB) $(SO)
	install -d $(PREFIX)/lib $(PREFIX)/include
	install -m 644 $(LIB) $(PREFIX)/lib/
	install -m 755 $(SO) $(PREFIX)/lib/
	install -m 644 include/antpeer.hpp $(PREFIX)/include/
	install -m 644 include/Ed25519Utils.hpp $(PREFIX)/include/
	ldconfig

uninstall:
	rm -f $(PREFIX)/lib/libantpeer.so $(PREFIX)/lib/libantpeer.a
	rm -f $(PREFIX)/include/antpeer.hpp
	rm -f $(PREFIX)/include/Ed25519Utils.hpp
	ldconfig

clean:
	rm -rf build
