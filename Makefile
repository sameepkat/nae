CC = clang++
CFLAGS = -Wall -Werror -std=c++20
SOURCES = src/server.cpp src/http_utils.cpp src/request_handler.cpp src/route_handler.cpp src/file_server.cpp utils/files_util.cpp
OBJECTS = $(SOURCES:.cpp=.o)
EXECUTABLE = server

all: $(EXECUTABLE)

$(EXECUTABLE): $(OBJECTS)
	$(CC) $(CFLAGS) -o $@ $^

%.o: %.cpp
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJECTS) $(EXECUTABLE)

.PHONY: all clean
