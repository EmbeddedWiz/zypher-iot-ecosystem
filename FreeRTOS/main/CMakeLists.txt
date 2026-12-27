# CMakeLists.txt for the main component of the ESP-IDF project
set(main_srcs
    "main.cpp"
    "network_processor.cpp"
    "net/net_discovery.cpp"
    "net/net_plain_session.cpp"
    "net/net_telemetry.cpp"
    "net/net_watchdog.cpp"
    "net/discovery_rules.cpp"
    "net/plain_session_rules.cpp"
    "net/telemetry_rules.cpp"
    "device_identity.cpp"
    "gpio_manager.cpp"
    "policy_store.cpp"
    "modules/active_module.cpp"
    "modules/led_module.cpp"
    "modules/relay_module.cpp"
    "ota/ota_selfcheck.cpp")

# TLS/OTA sources are compiled only when the secure transport is enabled.
if(CONFIG_ZYPHER_ENABLE_TLS)
    list(APPEND main_srcs
        "security/credential_store.cpp"
        "security/tls_config.cpp"
        "security/otp_verifier.cpp"
        "transport/frame_handler.cpp"
        "transport/tls_tcp_server.cpp"
        "certs/zypher_certs_generated.cpp")
    if(CONFIG_ZYPHER_OTA_ENABLE)
        list(APPEND main_srcs "ota/ota_service.cpp")
    endif()
    if(CONFIG_ZYPHER_ENABLE_BLE)
        list(APPEND main_srcs
            "radio_policy.cpp"
            "transport/ble_server.cpp"
            "transport/ble_device_proof.cpp"
            "transport/ble_plain_session.cpp"
            "transport/ble_secure_session.cpp")
    endif()
endif()

set(zypher_priv_reqs esp_wifi nvs_flash esp_event esp_netif wifi_provisioning lwip driver esp_driver_tsens led_strip
                     mbedtls app_update)
if(CONFIG_ZYPHER_ENABLE_BLE)
    list(APPEND zypher_priv_reqs bt)
endif()

idf_component_register(SRCS ${main_srcs}
                       INCLUDE_DIRS "." "../../common/include"
                       REQUIRES esp_netif
                       PRIV_REQUIRES ${zypher_priv_reqs})

# --- Auto-incrementing build number -------------------------------------------
# The counter is bumped once per CMake configure (not per ninja invocation).
# A per-build bump writes the header after ninja already scanned the headers,
# so the image gets linked with the previous version and the counter runs one
# ahead. Signing tools then claim a version the binary does not have. Doing the
# bump here keeps the header and the linked image on the same version.
set(ZYPHER_VERSION_FILE "${CMAKE_CURRENT_LIST_DIR}/../version.txt")
set(ZYPHER_COUNTER_FILE "${CMAKE_CURRENT_LIST_DIR}/../build_number.txt")
set(ZYPHER_VERSION_HEADER "${CMAKE_CURRENT_BINARY_DIR}/zypher_version_generated.hpp")

execute_process(COMMAND ${CMAKE_COMMAND}
    -DVERSION_FILE=${ZYPHER_VERSION_FILE}
    -DCOUNTER_FILE=${ZYPHER_COUNTER_FILE}
    -DOUT_FILE=${ZYPHER_VERSION_HEADER}
    -P ${CMAKE_CURRENT_LIST_DIR}/cmake/bump_version.cmake
    RESULT_VARIABLE ZYPHER_BUMP_RESULT)
if(NOT ZYPHER_BUMP_RESULT EQUAL 0)
    message(FATAL_ERROR "Zypher version bump failed (${ZYPHER_BUMP_RESULT})")
endif()
target_include_directories(${COMPONENT_LIB} PUBLIC ${CMAKE_CURRENT_BINARY_DIR})
