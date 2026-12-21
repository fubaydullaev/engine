enable_testing()

# A command that runs the test programs, as CMake 3.29's CMAKE_TEST_LAUNCHER
# (a list, e.g. "sde64;-spr;--" to run them on an emulated CPU); the perl and
# shell tests are not affected.
set(GOST_TEST_LAUNCHER "" CACHE STRING "Command list that runs the test programs")

set(TEST_ENVIRONMENT_COMMON
        TLS13_PATCHED_OPENSSL=${TLS13_PATCHED_OPENSSL}
        CMAKE_CURRENT_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}
        PERL5LIB=${CMAKE_CURRENT_SOURCE_DIR}/test
        OPENSSL_PROGRAM=${OPENSSL_PROGRAM}
        OPENSSL_MODULES=${CMAKE_RUNTIME_OUTPUT_DIRECTORY}
        OPENSSL_CRYPTO_LIBRARY=${OPENSSL_CRYPTO_LIBRARY}
        )

set(TEST_ENVIRONMENT_ENGINE
        ${TEST_ENVIRONMENT_COMMON}
        OPENSSL_ENGINES=${CMAKE_RUNTIME_OUTPUT_DIRECTORY}
        OPENSSL_CONF=${CMAKE_CURRENT_SOURCE_DIR}/test/engine.cnf
        )

set(TEST_ENVIRONMENT_PROVIDER
        ${TEST_ENVIRONMENT_COMMON}
        OPENSSL_MODULES=${CMAKE_RUNTIME_OUTPUT_DIRECTORY}
        OPENSSL_CONF=${CMAKE_CURRENT_SOURCE_DIR}/test/provider.cnf
        )

if(OZMST_BUILD_PROVIDER)
  set(TEST_ENVIRONMENT_OZMST_PROVIDER
        OPENSSL_MODULES=$<TARGET_FILE_DIR:ozmst_prov>
        OPENSSL_CONF=${CMAKE_CURRENT_SOURCE_DIR}/test/ozmst-provider.cnf
        OZMST_TEST_PROVIDER=ozmstprov)
  set(WITH_OZMST_PROVIDER WITH_OZMST_PROVIDER)
endif()

function(add_integration_test)
    set(_options WITH_ENGINE WITH_PROVIDER WITH_OZMST_PROVIDER)
    set(_oneValueArgs NAME)
    set(_multiValueArgs SOURCES LINK_LIBS)

    include(CMakeParseArguments)
    cmake_parse_arguments(_CRT "${_options}" "${_oneValueArgs}" "${_multiValueArgs}" ${ARGN})

    if(NOT _CRT_NAME)
        message(FATAL_ERROR "add_integration_test(): NAME is required")
    endif()
    if(NOT _CRT_SOURCES)
        set(_CRT_SOURCES ${_CRT_NAME}.c)
    endif()

    if(NOT _CRT_LINK_LIBS)
        set(_CRT_LINK_LIBS OpenSSL::Crypto)
    endif()

    add_executable(${_CRT_NAME} ${_CRT_SOURCES})
    target_link_libraries(${_CRT_NAME} PRIVATE ${_CRT_LINK_LIBS})

    function(_add_one_test TEST_SUFFIX ENV_VAR)
        set(TEST_NAME "${_CRT_NAME}-${TEST_SUFFIX}")
        add_test(NAME ${TEST_NAME} COMMAND ${GOST_TEST_LAUNCHER} $<TARGET_FILE:${_CRT_NAME}>)
        set_tests_properties(${TEST_NAME}
            PROPERTIES ENVIRONMENT "${${ENV_VAR}}")
    endfunction()

    if(_CRT_WITH_ENGINE)
        _add_one_test("with-engine" "TEST_ENVIRONMENT_ENGINE")
    endif()

    if(_CRT_WITH_PROVIDER)
        _add_one_test("with-provider" "TEST_ENVIRONMENT_PROVIDER")
    endif()
    if(_CRT_WITH_OZMST_PROVIDER)
        _add_one_test("with-ozmst-provider" "TEST_ENVIRONMENT_OZMST_PROVIDER")
    endif()
endfunction()

function(add_unit_test)
    set(_oneValueArgs NAME)
    set(_multiValueArgs SOURCES LINK_LIBS)

    include(CMakeParseArguments)
    cmake_parse_arguments(_CRT "${_options}" "${_oneValueArgs}" "${_multiValueArgs}" ${ARGN})

    if(NOT _CRT_NAME)
        message(FATAL_ERROR "add_unit_test(): NAME is required")
    endif()
    if(NOT _CRT_SOURCES)
        set(_CRT_SOURCES ${_CRT_NAME}.c)
    endif()

    if(NOT _CRT_LINK_LIBS)
        set(_CRT_LINK_LIBS OpenSSL::Crypto gost_core gost_core_additional_for_unittests)
    endif()

    add_executable(${_CRT_NAME} ${_CRT_SOURCES})
    target_link_libraries(${_CRT_NAME} PRIVATE ${_CRT_LINK_LIBS})
    add_test(NAME ${_CRT_NAME} COMMAND ${GOST_TEST_LAUNCHER} $<TARGET_FILE:${_CRT_NAME}>)
endfunction()

if (GOST_BUILD_ENGINE)
  set(WITH_ENGINE WITH_ENGINE)
endif()

if (GOST_BUILD_PROVIDER)
  set(WITH_PROVIDER WITH_PROVIDER)
endif()

add_integration_test(NAME test_digest ${WITH_ENGINE} ${WITH_PROVIDER})
if(GOST_BUILD_PROVIDER)
  add_integration_test(NAME test_ozmst285 WITH_PROVIDER)
endif()
if(GOST_BUILD_PROVIDER OR OZMST_BUILD_PROVIDER)
  add_integration_test(NAME test_ozmst286_provider ${WITH_PROVIDER} ${WITH_OZMST_PROVIDER}
                       LINK_LIBS OpenSSL::Crypto gost89)
  add_integration_test(NAME test_ozmst285_explicit ${WITH_PROVIDER} ${WITH_OZMST_PROVIDER}
                       LINK_LIBS OpenSSL::Crypto gost89)
  add_integration_test(NAME test_ozmst270_provider ${WITH_PROVIDER} ${WITH_OZMST_PROVIDER}
                       LINK_LIBS OpenSSL::Crypto gost89)
endif()
if(GOST_BUILD_PROVIDER)
  add_test(NAME test_ozmst286_explicit-with-provider
           COMMAND test_ozmst286_provider explicit)
  set_tests_properties(test_ozmst286_explicit-with-provider
                       PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")
endif()
if(OZMST_BUILD_PROVIDER)
  find_package(Python3 3.9 COMPONENTS Interpreter REQUIRED)
  add_test(NAME test_ozmst286_alg2_domain_rejections
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/test/check_ozmst286_domains.py"
      $<TARGET_FILE:test_ozmst286_alg2_domains> "${CMAKE_CURRENT_SOURCE_DIR}/test/ozmst286-domain-admissibility.vec")
  set_tests_properties(test_ozmst286_alg2_domain_rejections PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_OZMST_PROVIDER}")
  add_integration_test(NAME test_ozmst286_alg2_domains WITH_OZMST_PROVIDER LINK_LIBS OpenSSL::Crypto)
  target_compile_definitions(test_ozmst286_alg2_domains PRIVATE OZMST_DOMAIN_CORPUS="${CMAKE_CURRENT_SOURCE_DIR}/test/ozmst286-domain-admissibility.vec")
  add_integration_test(NAME test_ozmst286_alg2_lifecycle WITH_OZMST_PROVIDER LINK_LIBS OpenSSL::Crypto)
  add_integration_test(NAME test_ozmst286_alg1_provider WITH_OZMST_PROVIDER
                       SOURCES test_ozmst286_alg1_provider.c ozmst286_alg1.c LINK_LIBS OpenSSL::Crypto gost89)
  target_compile_definitions(test_ozmst286_alg1_provider PRIVATE OZMST286_CORPUS="${CMAKE_CURRENT_SOURCE_DIR}/test/ozmst286-alg1.vec")
  add_integration_test(NAME test_ozmst270_alg1_provider WITH_OZMST_PROVIDER
                       SOURCES test_ozmst270_alg1_provider.c ozmst270_alg1.c LINK_LIBS OpenSSL::Crypto)
  if(NOT TARGET test_ozmst285)
    add_executable(test_ozmst285 test_ozmst285.c)
    target_link_libraries(test_ozmst285 PRIVATE OpenSSL::Crypto)
  endif()
  add_test(NAME test_ozmst285-with-ozmst-provider
           COMMAND test_ozmst285 $<TARGET_FILE_DIR:ozmst_prov>)
  add_test(NAME test_ozmst286_explicit-with-ozmst-provider
           COMMAND test_ozmst286_provider explicit)
  set_tests_properties(test_ozmst286_explicit-with-ozmst-provider
                       PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_OZMST_PROVIDER}")
endif()
add_integration_test(NAME test_ciphers ${WITH_ENGINE} ${WITH_PROVIDER})
add_integration_test(NAME test_params ${WITH_ENGINE})
add_integration_test(NAME test_derive ${WITH_ENGINE})
add_integration_test(NAME test_sign ${WITH_ENGINE})
add_integration_test(NAME test_tls ${WITH_ENGINE} LINK_LIBS OpenSSL::Crypto OpenSSL::SSL)
add_integration_test(NAME test_context ${WITH_ENGINE} ${WITH_PROVIDER})
# add_integration_test(NAME test_tlstree ${WITH_ENGINE} ${WITH_PROVIDER}) # TODO: https://github.com/gost-engine/engine/issues/524
add_integration_test(NAME test_tls12additional ${WITH_ENGINE} ${WITH_PROVIDER}
                     LINK_LIBS OpenSSL::Crypto gost_core gost_core_additional_for_unittests)
add_integration_test(NAME test_ecdhe ${WITH_ENGINE}
                     LINK_LIBS OpenSSL::Crypto gost_core gost_core_additional_for_unittests)
add_integration_test(NAME test_pkcs12_rfc9337 ${WITH_ENGINE} ${WITH_PROVIDER})
add_integration_test(NAME test_raw_sign_prehash ${WITH_PROVIDER}
                     LINK_LIBS OpenSSL::Crypto)

if (NOT MSVC)
    if (GOST_BUILD_ENGINE AND GOST_BUILD_PROVIDER)
        # Phase 16d: confirm engine.cnf and provider.cnf produce
        # structurally equivalent PFXes (same OIDs + length fields, no
        # divergence in PBES2/PBKDF2/cipher-params/MAC layout).
        add_test(NAME test_pkcs12_rfc9337_cross_mode
                 COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/test/pkcs12_cross_mode_parity.sh
                         $<TARGET_FILE:test_pkcs12_rfc9337>
                         ${CMAKE_CURRENT_SOURCE_DIR}/test/engine.cnf
                         ${CMAKE_CURRENT_SOURCE_DIR}/test/provider.cnf)
        set_tests_properties(test_pkcs12_rfc9337_cross_mode
            PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_ENGINE}")
    endif()

    if (GOST_BUILD_ENGINE)
        add_test(NAME test_pkcs12_rfc9337_cli-with-engine
                 COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/test/pkcs12_rfc9337.sh)
        set_tests_properties(test_pkcs12_rfc9337_cli-with-engine
            PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_ENGINE}")
    endif()
endif()

if(TLS13_PATCHED_OPENSSL)
  add_integration_test(NAME test_mgm ${WITH_ENGINE} ${WITH_PROVIDER})
  add_integration_test(NAME test_tls13handshake ${WITH_PROVIDER} LINK_LIBS OpenSSL::Crypto OpenSSL::SSL)
endif()

add_unit_test(NAME test_curves)
add_unit_test(NAME test_subgroup)
add_unit_test(NAME test_ozmst270 LINK_LIBS OpenSSL::Crypto gost89)
add_unit_test(NAME test_ozmst270_alg2 LINK_LIBS OpenSSL::Crypto)
add_unit_test(NAME test_ozmst270_alg1
              SOURCES test_ozmst270_alg1.c ozmst270_alg1.c
              LINK_LIBS OpenSSL::Crypto)
add_unit_test(NAME test_ozmst285_alg1
              SOURCES test_ozmst285_alg1.c ozmst285_alg1.c
              LINK_LIBS OpenSSL::Crypto)
if(OZMST_BUILD_PROVIDER)
  add_test(NAME test_ozmst285_alg1-with-ozmst-provider
           COMMAND test_ozmst285_alg1 $<TARGET_FILE_DIR:ozmst_prov>)
endif()
add_executable(test_ozmst286_alg1 test_ozmst286_alg1.c ozmst286_alg1.c)
target_link_libraries(test_ozmst286_alg1 PRIVATE OpenSSL::Crypto)
add_test(NAME test_ozmst286_alg1
         COMMAND test_ozmst286_alg1 ${CMAKE_CURRENT_SOURCE_DIR}/test/ozmst286-alg1.vec)
add_executable(test_ozmst286_alg1_secure test_ozmst286_alg1_secure.c ozmst286_alg1.c)
target_link_libraries(test_ozmst286_alg1_secure PRIVATE OpenSSL::Crypto)
add_test(NAME test_ozmst286_alg1_secure
         COMMAND test_ozmst286_alg1_secure ${CMAKE_CURRENT_SOURCE_DIR}/test/ozmst286-alg1.vec)
add_unit_test(NAME test_ozmst286 LINK_LIBS OpenSSL::Crypto gost_core)
add_unit_test(NAME test_gost89)
add_unit_test(NAME test_gosthash)
add_unit_test(NAME test_gosthash2012)
# the architecture-specific code selected (GOST_TEST_HW_EXPECT, see test_hw.c)
add_unit_test(NAME test_hw)

if(NOT SKIP_PERL_TESTS)
    execute_process(COMMAND perl -MTest2::V0 -e ""
       ERROR_QUIET RESULT_VARIABLE MISSING_TEST2_V0)
    find_program(HAVE_PROVE NAMES prove)
    if(NOT MISSING_TEST2_V0 AND HAVE_PROVE)
      if (GOST_BUILD_ENGINE)
        add_test(NAME engine
            COMMAND prove --merge -PWrapOpenSSL ${CMAKE_CURRENT_SOURCE_DIR}/test :: engine)
        set_tests_properties(engine PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_ENGINE}")
      endif()
      if (GOST_BUILD_PROVIDER)
        add_test(NAME provider
            COMMAND prove --merge -PWrapOpenSSL ${CMAKE_CURRENT_SOURCE_DIR}/test :: provider)
        set_tests_properties(provider PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")
      endif()
    else()
      message(STATUS "No Test2::V0 perl module (engine and provider tests skipped)")
    endif()
endif()

add_custom_target(tcl_tests_provider
    COMMAND TLS13_PATCHED_OPENSSL=${TLS13_PATCHED_OPENSSL}
            OPENSSL_LIBCRYPTO=${OPENSSL_CRYPTO_LIBRARY}
            OPENSSL_APP=${OPENSSL_PROGRAM}
            TESTSRC=${CMAKE_SOURCE_DIR}/tcl_tests
            TESTDIR=${CMAKE_BINARY_DIR}/tcl_tests_provider
            OPENSSL_MODULES_DIR=${CMAKE_RUNTIME_OUTPUT_DIRECTORY}
            OPENSSL_CONF=${CMAKE_SOURCE_DIR}/tcl_tests/openssl-gost-provider.cnf
            sh ./runtest.sh
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}/tcl_tests)

add_custom_target(tcl_tests_engine
  COMMAND TLS13_PATCHED_OPENSSL=${TLS13_PATCHED_OPENSSL}
          OPENSSL_LIBCRYPTO=${OPENSSL_CRYPTO_LIBRARY}
          OPENSSL_APP=${OPENSSL_PROGRAM}
          TESTSRC=${CMAKE_SOURCE_DIR}/tcl_tests
          TESTDIR=${CMAKE_BINARY_DIR}/tcl_tests
          ENGINE_DIR=${CMAKE_RUNTIME_OUTPUT_DIRECTORY}
          OPENSSL_CONF=${CMAKE_SOURCE_DIR}/tcl_tests/openssl-gost-engine.cnf
          sh ./runtest.sh
  WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}/tcl_tests)

add_custom_target(tcl_tests)
if (GOST_BUILD_PROVIDER)
  add_dependencies(tcl_tests tcl_tests_provider)
endif()
if (GOST_BUILD_ENGINE)
  add_dependencies(tcl_tests tcl_tests_engine)
endif()

add_executable(test_ozmst286_alg1_generate test_ozmst286_alg1_generate.c ozmst286_alg1_generate.c ozmst286_alg1.c)
target_link_libraries(test_ozmst286_alg1_generate PRIVATE OpenSSL::Crypto)
add_test(NAME test_ozmst286_alg1_generate COMMAND test_ozmst286_alg1_generate
    ${CMAKE_CURRENT_SOURCE_DIR}/test/ozmst286-domain-entropy-1024-256.vec
    ${CMAKE_CURRENT_SOURCE_DIR}/test/ozmst286-domain-entropy-256-255.vec)

add_unit_test(NAME test_ozmst270_alg1_keys
              SOURCES test_ozmst270_alg1_keys.c ozmst270_alg1_keys.c ozmst270_alg1.c
              LINK_LIBS OpenSSL::Crypto)

add_executable(test_ozmst285_alg1_r test_ozmst285_alg1_r.c ozmst285_alg1.c)
target_link_libraries(test_ozmst285_alg1_r PRIVATE OpenSSL::Crypto)
add_test(NAME test_ozmst285_alg1_r COMMAND test_ozmst285_alg1_r ${CMAKE_CURRENT_SOURCE_DIR}/test/ozmst285-r-source.vec)
if(OZMST_BUILD_PROVIDER)
  add_test(NAME test_ozmst285_alg1_r_provider COMMAND test_ozmst285_alg1_r
      ${CMAKE_CURRENT_SOURCE_DIR}/test/ozmst285-r-source.vec $<TARGET_FILE_DIR:ozmst_prov>)
endif()

add_library(ozmst285_alg1_128_core STATIC ozmst285_alg1_128.c)
target_link_libraries(ozmst285_alg1_128_core PUBLIC OpenSSL::Crypto)
add_executable(test_ozmst285_alg1_128 test_ozmst285_alg1_128.c)
target_link_libraries(test_ozmst285_alg1_128 PRIVATE ozmst285_alg1_128_core)
add_test(NAME test_ozmst285_alg1_128 COMMAND test_ozmst285_alg1_128 ${CMAKE_CURRENT_SOURCE_DIR}/test/ozmst285-128-kernel.vec)

add_library(ozmst285_alg1_key_core STATIC ozmst285_alg1_key.c)
target_link_libraries(ozmst285_alg1_key_core PUBLIC OpenSSL::Crypto)
add_executable(test_ozmst285_alg1_key test_ozmst285_alg1_key.c ozmst285_alg1.c)
target_link_libraries(test_ozmst285_alg1_key PRIVATE ozmst285_alg1_key_core ozmst285_alg1_128_core)
add_test(NAME test_ozmst285_alg1_key COMMAND test_ozmst285_alg1_key ${CMAKE_CURRENT_SOURCE_DIR}/test/ozmst285-functional-keys.vec)

add_library(ozmst285_alg1_checked_core STATIC ozmst285_alg1_checked.c ozmst285_alg1.c)
target_link_libraries(ozmst285_alg1_checked_core PUBLIC ozmst285_alg1_key_core OpenSSL::Crypto)
add_executable(test_ozmst285_alg1_checked test_ozmst285_alg1_checked.c)
target_link_libraries(test_ozmst285_alg1_checked PRIVATE ozmst285_alg1_checked_core)
add_test(NAME test_ozmst285_alg1_checked COMMAND test_ozmst285_alg1_checked ${CMAKE_CURRENT_SOURCE_DIR}/test/ozmst285-checked-digest.vec)
if(OZMST_BUILD_PROVIDER)
  add_test(NAME test_ozmst285_alg1_checked_provider COMMAND test_ozmst285_alg1_checked
    ${CMAKE_CURRENT_SOURCE_DIR}/test/ozmst285-checked-digest.vec $<TARGET_FILE_DIR:ozmst_prov>)
endif()

add_executable(test_ozmst285_alg1_128_framed test_ozmst285_alg1_128_framed.c)
target_link_libraries(test_ozmst285_alg1_128_framed PRIVATE ozmst285_alg1_128_core)
add_test(NAME test_ozmst285_alg1_128_framed COMMAND test_ozmst285_alg1_128_framed ${CMAKE_CURRENT_SOURCE_DIR}/test/ozmst285-128-framed.vec)
