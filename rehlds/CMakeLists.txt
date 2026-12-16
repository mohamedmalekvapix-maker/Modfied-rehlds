#----------------------------------------
# 1. Preparing build:
#    rm -rf build
#    mkdir build && cd build
#
# 2. Select compiler and build it
# - Compile with Clang:
#    CC="clang" CXX="clang++" cmake ..
#    make
#
# - Compile with Intel C++ Compiler:
#    CC="icc" CXX="icpc" cmake ..
#    make
#
# - Compile with GCC Compiler:
#    cmake ..
#    make
#----------------------------------------

cmake_minimum_required(VERSION 3.1)
project(engine C CXX)

find_package(Threads REQUIRED)

option(DEBUG "Build with debug information." OFF)
option(USE_STATIC_LIBSTDC "Enables static linking libstdc++." OFF)

set(CMAKE_CXX_STANDARD 14)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD 99)

# Avoid -rdynamic -fPIC options
set(CMAKE_SHARED_LIBRARY_CXX_FLAGS "")
set(CMAKE_SHARED_LIBRARY_LINK_CXX_FLAGS "")

# Customer builds pin the server bind/Steam port at compile time. The default
# build targets 27015; pass -DSV_FORCED_PORT=27016 to build an engine for a
# second server on the same IP.
#
# The main server engine (built with -DSV_RUNTIME_PORT=ON) uses SV_FORCED_PORT
# only as the fallback default (27017 unless overridden) and reads the actual
# port and optional extra_ports from cs_port.cfg next to engine_i486.so at
# startup.
option(SV_RUNTIME_PORT "Read the server bind/Steam port from cs_port.cfg at startup" OFF)
if (SV_RUNTIME_PORT)
	set(_sv_forced_port_default "27017")
else()
	set(_sv_forced_port_default "27015")
endif()
set(SV_FORCED_PORT "${_sv_forced_port_default}" CACHE STRING "Game port pinned by this engine build (or runtime default)")

# Customer license gate. ON keeps the existing customer/test behavior. The
# main server build passes -DCSLIC_ENABLED=OFF so no license code, strings,
# TLS stack, or player gate are compiled into the engine.
option(CSLIC_ENABLED "Compile the customer license gate and HTTPS client into the engine" ON)

if (CSLIC_ENABLED)
	# Per-customer license identity. Defaults keep the existing test identity;
	# customer builds override these with -D options (see the customer workflow).
	set(CSLIC_CUSTOMER_CODE "CUST-TEST01" CACHE STRING "Customer code compiled into the engine")
	set(CSLIC_BUILD_CODE "CSMT-B-TEST01-AAAAAA" CACHE STRING "Build code compiled into the engine")
	set(CSLIC_ENGINE_VERSION "csmt-engine-test27016" CACHE STRING "Engine version sent to the license server")

	string(LENGTH "${CSLIC_CUSTOMER_CODE}" CSLIC_CUSTOMER_CODE_LEN)
	if (CSLIC_CUSTOMER_CODE_LEN LESS 2 OR CSLIC_CUSTOMER_CODE_LEN GREATER 31 OR NOT "${CSLIC_CUSTOMER_CODE}" MATCHES "^[A-Z0-9][A-Z0-9-]*$")
		message(FATAL_ERROR "Invalid CSLIC_CUSTOMER_CODE: ${CSLIC_CUSTOMER_CODE}")
	endif()
	string(LENGTH "${CSLIC_BUILD_CODE}" CSLIC_BUILD_CODE_LEN)
	if (CSLIC_BUILD_CODE_LEN LESS 2 OR CSLIC_BUILD_CODE_LEN GREATER 63 OR NOT "${CSLIC_BUILD_CODE}" MATCHES "^[A-Z0-9][A-Z0-9-]*$")
		message(FATAL_ERROR "Invalid CSLIC_BUILD_CODE: ${CSLIC_BUILD_CODE}")
	endif()
	string(LENGTH "${CSLIC_ENGINE_VERSION}" CSLIC_ENGINE_VERSION_LEN)
	if (CSLIC_ENGINE_VERSION_LEN LESS 1 OR CSLIC_ENGINE_VERSION_LEN GREATER 64 OR NOT "${CSLIC_ENGINE_VERSION}" MATCHES "^[A-Za-z0-9._-]+$")
		message(FATAL_ERROR "Invalid CSLIC_ENGINE_VERSION: ${CSLIC_ENGINE_VERSION}")
	endif()
endif()

set(COMPILE_FLAGS "-m32 -U_FORTIFY_SOURCE -DFORTIFY_SOURCE=0 -DSV_FORCED_PORT=${SV_FORCED_PORT}")
set(LINK_FLAGS "-m32")

set(COMPILE_FLAGS "${COMPILE_FLAGS} -Wall -fno-rtti -fno-exceptions -fno-strict-aliasing -fno-strict-overflow")

# Remove noxref code and data
set(COMPILE_FLAGS "${COMPILE_FLAGS} -ffunction-sections -fdata-sections")

if (DEBUG)
	set(COMPILE_FLAGS "${COMPILE_FLAGS} -g3 -O3 -ggdb")
else()
	set(COMPILE_FLAGS "${COMPILE_FLAGS} -g0 -O3 -fno-stack-protector")
endif()

# Check Intel C++ compiler
if ("$ENV{CXX}" MATCHES "icpc")
	# -fp-model=precise
	# ICC uses -fp-model fast=1 by default for more aggressive optimizations on floating-point calculations
	# https://software.intel.com/content/www/us/en/develop/documentation/cpp-compiler-developer-guide-and-reference/top/compiler-reference/compiler-options/compiler-option-details/floating-point-options/fp-model-fp.html#fp-model-fp_GUID-99936BBA-1508-4E9F-AC09-FA98613CE2F5
	set(COMPILE_FLAGS "${COMPILE_FLAGS} \
		-fp-model=precise\
		-fasm-blocks\
		-Qoption,cpp,--treat_func_as_string_literal_cpp")

	set(LINK_FLAGS "${LINK_FLAGS} -static-intel -no-intel-extensions")

	if (NOT DEBUG)
		set(COMPILE_FLAGS "${COMPILE_FLAGS} -ipo")
		set(LINK_FLAGS "${LINK_FLAGS} -ipo")
	endif()
else()
	# Produce code optimized for the most common IA32/AMD64/EM64T processors.
	# As new processors are deployed in the marketplace, the behavior of this option will change.
	set(COMPILE_FLAGS "${COMPILE_FLAGS} \
		-mtune=generic -msse3\
		-fpermissive -fno-sized-deallocation\
		-Wno-unknown-pragmas -Wno-invalid-offsetof\
		-Wno-unused-variable -Wno-unused-result -Wno-unused-function -Wno-delete-non-virtual-dtor\
		-Wno-write-strings -Wno-format\
		-Wno-sign-compare -Wno-strict-aliasing -Wno-ignored-attributes")

	# Check if not Clang compiler
	if (NOT "$ENV{CXX}" MATCHES "clang")
		set(COMPILE_FLAGS "${COMPILE_FLAGS} -fno-plt -Wno-unused-but-set-variable")

		# GCC >= 8.3
		if (CMAKE_CXX_COMPILER_VERSION VERSION_GREATER_EQUAL 8.0)
			set(COMPILE_FLAGS "${COMPILE_FLAGS} -Wno-stringop-truncation -Wno-format-truncation -Wno-class-memaccess")
		endif()
	endif()
endif()

# GCC >= 8.3
if (CMAKE_CXX_COMPILER_VERSION VERSION_GREATER_EQUAL 8.0)
	set(COMPILE_FLAGS "${COMPILE_FLAGS} -fcf-protection=none")
endif()

if (NOT DEBUG)
	set(LINK_FLAGS "${LINK_FLAGS} \
		-Wl,-gc-sections -Wl,--version-script=\"${PROJECT_SOURCE_DIR}/../version_script.lds\"")
endif()

set(PROJECT_SRC_DIR
	"${PROJECT_SOURCE_DIR}"
	"${PROJECT_SOURCE_DIR}/engine"
	"${PROJECT_SOURCE_DIR}/common"
	"${PROJECT_SOURCE_DIR}/pm_shared"
	"${PROJECT_SOURCE_DIR}/rehlds"
	"${PROJECT_SOURCE_DIR}/testsuite"
	"${PROJECT_SOURCE_DIR}/unittests"
)

set(PROJECT_BZIP2_DIR
	"${PROJECT_SOURCE_DIR}/../dep/bzip2/include"
)

set(PROJECT_CPPUNITLITE_DIR
	"${PROJECT_SOURCE_DIR}/../dep/cppunitlite/include"
)

set(PROJECT_PUBLIC_DIR
	"${PROJECT_SOURCE_DIR}/public"
	"${PROJECT_SOURCE_DIR}/public/rehlds"
)

set(ENGINE_SRCS
	engine/sv_main.cpp
	engine/sv_user.cpp
	engine/sv_phys.cpp
	engine/sv_move.cpp
	engine/sv_pmove.cpp
	engine/sv_mt_pmove.cpp
	engine/sv_log.cpp
	engine/sv_remoteaccess.cpp
	engine/sv_steam3.cpp
	engine/sv_upld.cpp
	engine/sys_dll.cpp
	engine/sys_dll2.cpp
	engine/sys_engine.cpp
	engine/sys_linuxwind.cpp
	engine/SystemWrapper.cpp
	engine/host.cpp
	engine/host_cmd.cpp
	engine/net_chan.cpp
	engine/net_ws.cpp
	engine/pmove.cpp
	engine/pmovetst.cpp
	engine/pr_cmds.cpp
	engine/pr_edict.cpp
	engine/wad.cpp
	engine/model.cpp
	engine/mt_mapload.cpp
	engine/world.cpp
	engine/zone.cpp
	engine/cmd.cpp
	engine/cmodel.cpp
	engine/com_custom.cpp
	engine/common.cpp
	engine/crc.cpp
	engine/cvar.cpp
	engine/decals.cpp
	engine/delta.cpp
	engine/delta_jit.cpp
	engine/ed_strpool.cpp
	engine/filesystem.cpp
	engine/filesystem_internal.cpp
	engine/hashpak.cpp
	engine/info.cpp
	engine/ipratelimit.cpp
	engine/l_studio.cpp
	engine/textures.cpp
	engine/tmessage.cpp
	engine/traceinit.cpp
	engine/unicode_strtools.cpp
	engine/buildnum.cpp
	engine/mathlib.cpp
	engine/mathlib_sse.cpp
	engine/md5.cpp
	engine/mem.cpp
	engine/module.cpp
	engine/r_studio.cpp
	engine/vid_null.cpp
	engine/cl_null.cpp
	engine/snd_null.cpp
	engine/sse_mathfun.cpp
	engine/public_amalgamation.cpp
	rehlds/flight_recorder.cpp
	rehlds/FlightRecorderImpl.cpp
	rehlds/hookchains_impl.cpp
	rehlds/main.cpp
	rehlds/platform.cpp
	rehlds/public_amalgamation.cpp
	rehlds/rehlds_api_impl.cpp
	rehlds/rehlds_interfaces_impl.cpp
	rehlds/rehlds_messagemngr_impl.cpp
	rehlds/rehlds_security.cpp
)

if (CSLIC_ENABLED)
	list(APPEND ENGINE_SRCS engine/cs_license.cpp)
endif()

set(UNITTESTS_SRCS
	unittests/common_tests.cpp
	unittests/crc32c_tests.cpp
	unittests/delta_tests.cpp
	unittests/download_tests.cpp
	unittests/info_tests.cpp
	unittests/mathlib_tests.cpp
	unittests/rehlds_tests_shared.cpp
	unittests/rehlds_tests_shared.h
	unittests/security_tests.cpp
	unittests/struct_offsets_tests.cpp
	unittests/TestRunner.cpp
	unittests/tmessage_tests.cpp
	unittests/unicode_tests.cpp
)

set(COMMON_SRCS
	"common/BaseSystemModule.cpp"
	"common/ObjectList.cpp"
	"common/TokenLine.cpp"
)

set(PUBLIC_SRCS
	"public/tier0/dbg.cpp"
	"public/registry.cpp"
	"public/steamid.cpp"
	"public/utlbuffer.cpp"
)

# ---------------------------------------------------------------------------
# License gate dependencies (customer builds only)
#
# BearSSL (MIT) is used for the TLS 1.2 client and Monocypher (BSD-2/CC0)
# for Ed25519 verification. Both are plain C and are statically linked into
# engine_i486.so, so no extra shared objects are needed on the game host.
# With -DCSLIC_ENABLED=OFF none of this is built or linked.
# ---------------------------------------------------------------------------

if (CSLIC_ENABLED)
	file(GLOB_RECURSE CSLIC_BEARSSL_SRCS
		"${PROJECT_SOURCE_DIR}/third_party/bearssl/src/*.c"
	)

	add_library(cslic_bearssl STATIC
		${CSLIC_BEARSSL_SRCS}
		"${PROJECT_SOURCE_DIR}/engine/cs_license_trust.c"
	)

	target_include_directories(cslic_bearssl
		PUBLIC "${PROJECT_SOURCE_DIR}/third_party/bearssl/inc"
		PRIVATE
			"${PROJECT_SOURCE_DIR}/third_party/bearssl/src"
			"${PROJECT_SOURCE_DIR}/engine"
	)

	set_target_properties(cslic_bearssl PROPERTIES
		COMPILE_FLAGS "-m32 -O2 -fno-stack-protector -fno-strict-aliasing"
		C_STANDARD 99
	)

	add_library(cslic_monocypher STATIC
		"${PROJECT_SOURCE_DIR}/third_party/monocypher/monocypher.c"
		"${PROJECT_SOURCE_DIR}/third_party/monocypher/monocypher-ed25519.c"
	)

	target_include_directories(cslic_monocypher
		PUBLIC "${PROJECT_SOURCE_DIR}/third_party/monocypher"
	)

	set_target_properties(cslic_monocypher PROPERTIES
		COMPILE_FLAGS "-m32 -O2 -fno-stack-protector -fno-strict-aliasing"
		C_STANDARD 99
	)
endif()

if (CMAKE_BUILD_TYPE MATCHES Unittests)
	if (NOT TARGET cppunitlite)
		add_subdirectory(../dep/cppunitlite cppunitlite)
	endif()

	add_executable(engine ${appversion.sh} ${ENGINE_SRCS})
	target_link_libraries(engine PRIVATE cppunitlite)
else()
	add_library(engine SHARED ${appversion.sh} ${ENGINE_SRCS})
endif()

target_link_libraries(engine PRIVATE Threads::Threads)

if (NOT TARGET bzip2)
	add_subdirectory(../dep/bzip2 bzip2)
endif()

if (NOT TARGET appversion)
	add_custom_target(appversion DEPENDS COMMAND "${PROJECT_SOURCE_DIR}/version/appversion.sh" "${PROJECT_SOURCE_DIR}/..")
endif()

add_dependencies(engine appversion)

target_include_directories(engine PRIVATE
	${PROJECT_SRC_DIR}
	${PROJECT_BZIP2_DIR}
	${PROJECT_CPPUNITLITE_DIR}
	${PROJECT_PUBLIC_DIR}
)

if (CSLIC_ENABLED)
	target_include_directories(engine PRIVATE
		"${PROJECT_SOURCE_DIR}/third_party/bearssl/inc"
		"${PROJECT_SOURCE_DIR}/third_party/monocypher"
	)
endif()

target_compile_definitions(engine PRIVATE
	SWDS
	REHLDS_JIT
	REHLDS_SSE
	REHLDS_FIXES
	REHLDS_CHECKS
	REHLDS_API
	REHLDS_SELF
	REHLDS_OPT_PEDANTIC
	HAVE_OPT_STRTOOLS
	USE_BREAKPAD_HANDLER
	_LINUX
	LINUX
	_GLIBCXX_USE_CXX11_ABI=0
	_stricmp=strcasecmp
	_strnicmp=strncasecmp
	_strdup=strdup
	_unlink=unlink
	_vsnprintf=vsnprintf
	_vsnwprintf=vswprintf

	$<$<CONFIG:Unittests>:
	REHLDS_UNIT_TESTS REHLDS_SSE REHLDS_JIT>
)

if (CSLIC_ENABLED)
	target_compile_definitions(engine PRIVATE
		CSLIC_ENABLED=1
		CSLIC_CUSTOMER_CODE="${CSLIC_CUSTOMER_CODE}"
		CSLIC_BUILD_CODE="${CSLIC_BUILD_CODE}"
		CSLIC_ENGINE_VERSION="${CSLIC_ENGINE_VERSION}"
	)
endif()

if (SV_RUNTIME_PORT)
	target_compile_definitions(engine PRIVATE SV_RUNTIME_PORT=1)
endif()

target_sources(engine PRIVATE
	${COMMON_SRCS}
	${PUBLIC_SRCS}

	$<$<CONFIG:Unittests>:
	${UNITTESTS_SRCS}>
)

target_link_libraries(engine PRIVATE
	dl
	rt
	m
	aelf32
	bzip2
	steam_api
)

if (CSLIC_ENABLED)
	target_link_libraries(engine PRIVATE
		cslic_bearssl
		cslic_monocypher
	)
endif()

if (USE_STATIC_LIBSTDC)
	target_compile_definitions(engine PRIVATE BUILD_STATIC_LIBSTDC)
	set(LINK_FLAGS "${LINK_FLAGS} -static-libgcc -static-libstdc++")
endif()

set(LINK_FLAGS "${LINK_FLAGS} \
	-Wl,-rpath,'$ORIGIN/.' \
	-L${PROJECT_SOURCE_DIR}/lib/linux32")

set(LINK_FLAGS "${LINK_FLAGS} -Wl,-z,notext")

set_target_properties(engine PROPERTIES
	OUTPUT_NAME engine_i486
	PREFIX ""
	COMPILE_FLAGS ${COMPILE_FLAGS}
	LINK_FLAGS ${LINK_FLAGS}
	POSITION_INDEPENDENT_CODE OFF
)
