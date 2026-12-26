CXX ?= g++
CXXFLAGS = -std=c++17 -Wall -Werror -O0 -g -Wno-format -Wno-unused-result \
           -Wno-pointer-arith

SRCS = globals.cpp loader.cpp kernel.cpp syscall.cpp plt.cpp sim.cpp main.cpp
OBJS = $(SRCS:.cpp=.o)
TARGET = ../../emu_scenet

$(TARGET): $(OBJS)
	$(CXX) $(CXXFLAGS) -o $@ $^ -lpthread

%.o: %.cpp emu.h
	$(CXX) $(CXXFLAGS) -c -o $@ $<

clean:
	rm -f $(OBJS) $(TARGET)

.PHONY: clean
