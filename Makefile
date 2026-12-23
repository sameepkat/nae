CC = clang++
CFLAGS = -Wall -Werror -std=c++20
LDFLAGS = -lssl -lcrypto
SOURCES = src/server.cpp src/http_utils.cpp src/request_handler.cpp src/route_handler.cpp src/file_server.cpp src/config.cpp src/proxy.cpp src/tls.cpp src/auto_tls.cpp utils/files_util.cpp
OBJECTS = $(SOURCES:.cpp=.o)
EXECUTABLE = nae

all: $(EXECUTABLE)

$(EXECUTABLE): $(OBJECTS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

%.o: %.cpp
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJECTS) $(EXECUTABLE)

.PHONY: all clean
