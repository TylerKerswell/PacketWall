

cmake_minimum_required(VERSION 3.28)
project(PacketWall LANGUAGES C)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)


set(PROJECT_INCLUDE_DIR ${CMAKE_SOURCE_DIR}/include)

add_subdirectory(src)

target_include_directories(packetwall PUBLIC ${PROJECT_INCLUDE_DIR})

file(COPY ${CMAKE_SOURCE_DIR}/configurations/ DESTINATION ${CMAKE_BINARY_DIR}/configurations)


