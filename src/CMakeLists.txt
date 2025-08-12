

find_package(PkgConfig REQUIRED)
pkg_check_modules(NFQUEUE REQUIRED IMPORTED_TARGET libnetfilter_queue)


add_library(packetwall filter.c parser.c)

target_link_libraries(packetwall PUBLIC PkgConfig::NFQUEUE)

add_executable(packetwall_cli main.c)

# Link CLI -> library
target_link_libraries(packetwall_cli PRIVATE packetwall)