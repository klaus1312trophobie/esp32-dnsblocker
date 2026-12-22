# PC-Tests für die DNS-Blocker-Logik. Kein ESP nötig, nichts wird geflasht.
#   make test        -> Unit-Tests + Integrationstests (mit AddressSanitizer)
#   make tsan        -> dasselbe mit ThreadSanitizer (findet Race Conditions)
LIB := ../lib/dnsblock
SRC := $(wildcard $(LIB)/*.cpp)
CXX ?= g++
WARN := -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wno-sign-conversion
SAN ?= -fsanitize=address,undefined -fno-omit-frame-pointer
CXXFLAGS := -std=c++17 -O1 -g $(WARN) -I$(LIB) -pthread

all: unit_tests pc_server

# Weboberfläche (web/index.html) als C++-Text einpacken
$(LIB)/web_ui.h: ../web/index.html ../tools/embed_web_ui.py
	python3 ../tools/embed_web_ui.py

unit_tests: unit_tests.cpp $(SRC) $(wildcard $(LIB)/*.h) $(LIB)/web_ui.h
	$(CXX) $(CXXFLAGS) $(SAN) -o $@ unit_tests.cpp $(SRC)

pc_server: pc_server.cpp $(SRC) $(wildcard $(LIB)/*.h) $(LIB)/web_ui.h
	$(CXX) $(CXXFLAGS) $(SAN) -o $@ pc_server.cpp $(SRC)

test: unit_tests pc_server
	./unit_tests
	python3 -I test_integration.py

tsan:
	$(MAKE) clean
	$(MAKE) SAN=-fsanitize=thread test

clean:
	rm -f unit_tests pc_server

.PHONY: all test tsan clean
