CXX = g++
CXXFLAGS = -O2 -std=c++17 -MMD -MP

SRCS = $(wildcard *.cpp)
OBJS = $(SRCS:.cpp=.o)
DEPS = $(OBJS:.o=.d)

app: $(OBJS)
	$(CXX) -o $@ $^ -luuid

-include $(DEPS)

.PHONY: clean
clean:
	rm -f $(OBJS) $(DEPS) app
