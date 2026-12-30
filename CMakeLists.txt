cmake_minimum_required(VERSION 3.20)
project(keyhold LANGUAGES C CXX VERSION 0.1.0)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

include(GNUInstallDirs)
find_package(PkgConfig REQUIRED)
find_package(Threads REQUIRED)
find_package(Qt6 6.5 REQUIRED COMPONENTS Core DBus)
pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium>=1.0.18)
pkg_check_modules(SYSTEMD REQUIRED IMPORTED_TARGET libsystemd)
find_library(PAM_LIBRARY pam REQUIRED)

add_compile_options(-Wall -Wextra)
add_compile_definitions(QT_NO_CAST_FROM_ASCII QT_NO_KEYWORDS)
add_compile_definitions(KEYHOLD_VERSION="${PROJECT_VERSION}")

option(TEST_POINTS "Points where a test can kill a process; never in a build that is shipped" OFF)
if(TEST_POINTS)
    add_compile_definitions(KEYHOLD_TEST_POINTS)
endif()

# secrets, crypto and messages, shared by all processes
add_library(keyholdcommon STATIC src/common/secret.cpp src/common/crypto.cpp src/common/code.cpp src/common/codetext.c
            src/common/wire.cpp src/common/channel.cpp src/common/files.cpp src/common/crashpoint.cpp)
target_include_directories(keyholdcommon PUBLIC src/common)
target_link_libraries(keyholdcommon PUBLIC PkgConfig::SODIUM PkgConfig::SYSTEMD crypt)

# what a backend is made of
add_library(keyholdbackend STATIC src/backend/server.cpp src/backend/failures.cpp)
target_include_directories(keyholdbackend PUBLIC src/backend)
target_link_libraries(keyholdbackend PUBLIC keyholdcommon Threads::Threads)

add_library(keyholdclient STATIC src/backend/client.cpp)
target_include_directories(keyholdclient PUBLIC src/backend)
target_link_libraries(keyholdclient PUBLIC keyholdcommon)

add_executable(keyhold-software src/backend/software-main.cpp src/backend/software.cpp)
target_link_libraries(keyhold-software PRIVATE keyholdbackend)
install(TARGETS keyhold-software DESTINATION ${CMAKE_INSTALL_LIBEXECDIR}/keyhold)

add_executable(keyhold-account src/account/main.cpp)
target_link_libraries(keyhold-account PRIVATE keyholdcommon ${PAM_LIBRARY})
install(TARGETS keyhold-account DESTINATION ${CMAKE_INSTALL_LIBEXECDIR}/keyhold)

# the file format, also for the recovery tool
add_library(keyholdstore STATIC src/store/store.cpp)
target_include_directories(keyholdstore PUBLIC src/store)
target_link_libraries(keyholdstore PUBLIC keyholdcommon Qt6::Core)

add_library(keyholdvault STATIC src/daemon/vault.cpp src/daemon/account.cpp)
target_include_directories(keyholdvault PUBLIC src/daemon)
target_link_libraries(keyholdvault PUBLIC keyholdstore keyholdclient keyholdbackend)

add_executable(keyholdd src/daemon/main.cpp src/daemon/config.cpp src/daemon/identity.cpp src/daemon/secretfd.cpp
               src/daemon/worker.cpp src/daemon/unlocksocket.cpp src/daemon/names.cpp src/daemon/prompt.cpp
               src/daemon/service.cpp src/daemon/interfaces.cpp src/daemon/secretfd.h src/daemon/worker.h
               src/daemon/unlocksocket.h src/daemon/prompt.h src/daemon/service.h src/daemon/interfaces.h)
set_target_properties(keyholdd PROPERTIES AUTOMOC ON)
target_link_libraries(keyholdd PRIVATE keyholdvault Qt6::DBus Threads::Threads)
install(TARGETS keyholdd DESTINATION ${CMAKE_INSTALL_LIBEXECDIR}/keyhold)

add_executable(keyholdctl src/ctl/main.cpp)
target_link_libraries(keyholdctl PRIVATE keyholdstore Qt6::DBus)
install(TARGETS keyholdctl DESTINATION ${CMAKE_INSTALL_BINDIR})

# for questions of polkit: which program asks, and the finger beside the PIN
add_executable(keyhold-program src/polkit/program.cpp src/daemon/identity.cpp)
target_include_directories(keyhold-program PRIVATE src/daemon)
target_link_libraries(keyhold-program PRIVATE keyholdcommon)
add_executable(keyhold-connected src/polkit/connected.cpp)
install(TARGETS keyhold-program keyhold-connected DESTINATION ${CMAKE_INSTALL_LIBEXECDIR}/keyhold)

# programs of the session that wait for the first unlock
foreach(program keyhold-autostart-generator:generator keyhold-first-unlock:release)
    string(REPLACE ":" ";" program ${program})
    list(GET program 0 name)
    list(GET program 1 source)
    add_executable(${name} src/autostart/${source}.cpp)
    target_link_libraries(${name} PRIVATE PkgConfig::SYSTEMD)
endforeach()
install(TARGETS keyhold-autostart-generator DESTINATION ${CMAKE_INSTALL_PREFIX}/lib/systemd/user-generators)
install(TARGETS keyhold-first-unlock DESTINATION ${CMAKE_INSTALL_LIBEXECDIR}/keyhold)

set(PAM_MODULE_DIR "${CMAKE_INSTALL_LIBDIR}/security" CACHE STRING "Where PAM looks for its modules")
add_library(pam_keyhold MODULE src/pam/pam_keyhold.c src/common/codetext.c)
target_include_directories(pam_keyhold PRIVATE src/common)
set_target_properties(pam_keyhold PROPERTIES PREFIX "" C_VISIBILITY_PRESET default)
target_compile_definitions(pam_keyhold PRIVATE _GNU_SOURCE)
target_link_libraries(pam_keyhold PRIVATE ${PAM_LIBRARY})
install(TARGETS pam_keyhold DESTINATION ${PAM_MODULE_DIR})

# the Android logic over exchangeable devices
add_library(keyholdtee STATIC src/tee/teebackend.cpp)
target_include_directories(keyholdtee PUBLIC src/tee)
target_link_libraries(keyholdtee PUBLIC keyholdbackend)

# the same over the HALs of a real one
add_library(keyholdandroid STATIC src/tee/android/hwbinder.cpp src/tee/android/keymaster.cpp src/tee/android/gatekeeper.cpp
            src/tee/android/keymastersocket.cpp src/tee/android/finger.cpp)
target_include_directories(keyholdandroid PUBLIC src/tee/android)
target_link_libraries(keyholdandroid PUBLIC keyholdtee)
add_executable(keyhold-android-tee src/tee/android/main.cpp)
target_link_libraries(keyhold-android-tee PRIVATE keyholdandroid)
install(TARGETS keyhold-android-tee DESTINATION ${CMAKE_INSTALL_LIBEXECDIR}/keyhold)

enable_testing()
option(BUILD_TESTING "Build the simulator and the tests" ON)
if(BUILD_TESTING)
    # never installed
    add_executable(keyhold-simulator src/simulator/main.cpp src/simulator/simulator.cpp)
    target_link_libraries(keyhold-simulator PRIVATE keyholdtee)

    add_executable(common-test tests/common-test.cpp)
    target_link_libraries(common-test PRIVATE keyholdbackend)
    add_test(NAME common COMMAND common-test)

    if(TEST_POINTS)
        add_executable(vault-test tests/vault-test.cpp)
        target_link_libraries(vault-test PRIVATE keyholdvault)
        target_compile_definitions(vault-test PRIVATE BIN_DIR="${CMAKE_BINARY_DIR}")
        add_test(NAME vault COMMAND vault-test)
    endif()

    add_executable(android-test tests/android-test.cpp)
    target_link_libraries(android-test PRIVATE keyholdandroid)
    add_test(NAME android COMMAND android-test)

    add_executable(finger-by-hand tests/finger-by-hand.cpp)
    target_link_libraries(finger-by-hand PRIVATE keyholdclient)

    add_executable(conformance tests/conformance.cpp)
    target_link_libraries(conformance PRIVATE keyholdclient)
    add_test(NAME conformance-software COMMAND ${CMAKE_SOURCE_DIR}/tests/conformance.sh $<TARGET_FILE:conformance>
             $<TARGET_FILE:keyhold-software>)
    add_test(NAME conformance-simulator COMMAND ${CMAKE_SOURCE_DIR}/tests/conformance.sh $<TARGET_FILE:conformance>
             $<TARGET_FILE:keyhold-simulator>)
endif()

# what a shell, a lock screen and settings need, as QML module: nothing in them depends on keyhold when it is built
option(QML_MODULE "The QML module io.github.masterxq.keyhold" ON)
if(QML_MODULE)
    find_package(Qt6 6.8 REQUIRED COMPONENTS Network Quick)
    qt_policy(SET QTP0001 NEW)
    qt_policy(SET QTP0004 NEW)
    set_source_files_properties(src/qml/Texts.qml src/qml/Actions.qml src/qml/PinInput.qml PROPERTIES QT_QML_SINGLETON_TYPE TRUE)
    set(QML_FILES Shell Texts Actions PromptWindow PromptCard PromptKeypad PageWindow CodeView CodeField LockScreen PinField PinInput KeyboardOpener NewPinForm Buttons SecurityView SecurityPage ChipWarning ChipButtons)
    foreach(file ${QML_FILES})
        list(APPEND QML_PATHS src/qml/${file}.qml)
        set_source_files_properties(src/qml/${file}.qml PROPERTIES QT_RESOURCE_ALIAS ${file}.qml)
    endforeach()
    qt_add_qml_module(keyholdqml URI io.github.masterxq.keyhold VERSION 1.0 PLUGIN_TARGET keyholdqml
                      OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/qml/io/github/masterxq/keyhold
                      SOURCES src/qml/agent.cpp src/qml/agent.h src/qml/settings.cpp src/qml/settings.h src/qml/lockstate.cpp
                      src/qml/lockstate.h src/qml/service.cpp src/qml/service.h
                      src/qml/question.h src/qml/polkitagent.cpp src/qml/polkitagent.h src/qml/polkithelper.cpp
                      src/qml/polkithelper.h
                      QML_FILES ${QML_PATHS})
    target_include_directories(keyholdqml PRIVATE src/qml)
    target_link_libraries(keyholdqml PRIVATE Qt6::DBus Qt6::Network Qt6::Quick PkgConfig::SYSTEMD)
    set(QML_DIR ${QT6_INSTALL_QML}/io/github/masterxq/keyhold)
    if(NOT IS_ABSOLUTE ${QML_DIR})
        set(QML_DIR ${QT6_INSTALL_PREFIX}/${QML_DIR})
    endif()
    install(TARGETS keyholdqml DESTINATION ${QML_DIR})
    install(FILES ${CMAKE_BINARY_DIR}/qml/io/github/masterxq/keyhold/qmldir
                  ${CMAKE_BINARY_DIR}/qml/io/github/masterxq/keyhold/keyholdqml.qmltypes DESTINATION ${QML_DIR})
    install(FILES data/polkit-agent/keyhold.conf DESTINATION ${CMAKE_INSTALL_PREFIX}/lib/systemd/user/plasma-polkit-agent.service.d)
    # a step of the initial setup of Plasma Mobile
    install(DIRECTORY data/initialstart/ DESTINATION
            ${CMAKE_INSTALL_DATADIR}/plasma/mobileinitialstart/io.github.masterxq.keyhold.initialstart)
endif()

option(DEMO "keyhold-demo, an application with a key of its own" ON)
if(DEMO)
    find_package(Qt6 6.8 REQUIRED COMPONENTS Quick)
    find_package(KF6I18n REQUIRED)
    qt_policy(SET QTP0001 NEW)
    set_source_files_properties(demo/Main.qml PROPERTIES QT_RESOURCE_ALIAS Main.qml)
    add_executable(keyhold-demo demo/main.cpp demo/vault.cpp demo/vault.h)
    set_target_properties(keyhold-demo PROPERTIES AUTOMOC ON)
    qt_add_qml_module(keyhold-demo URI KeyholdDemo VERSION 1.0 QML_FILES demo/Main.qml)
    target_link_libraries(keyhold-demo PRIVATE Qt6::Quick Qt6::DBus KF6::I18n KF6::I18nQml PkgConfig::SODIUM)
    install(TARGETS keyhold-demo DESTINATION ${CMAKE_INSTALL_BINDIR})
    install(FILES demo/io.github.masterxq.keyhold-demo.desktop DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
endif()

install(FILES docs/keyholdctl.1 DESTINATION ${CMAKE_INSTALL_MANDIR}/man1)

find_program(MSGFMT msgfmt REQUIRED)
foreach(language de)
    add_custom_command(OUTPUT ${language}.mo DEPENDS po/${language}.po
                       COMMAND ${MSGFMT} --check -o ${language}.mo ${CMAKE_SOURCE_DIR}/po/${language}.po)
    add_custom_target(translation-${language} ALL DEPENDS ${language}.mo)
    install(FILES ${CMAKE_CURRENT_BINARY_DIR}/${language}.mo DESTINATION ${CMAKE_INSTALL_LOCALEDIR}/${language}/LC_MESSAGES
            RENAME keyhold.mo)
endforeach()

set(UNIT_DIR ${CMAKE_INSTALL_PREFIX}/lib/systemd/system)
foreach(unit keyhold.service keyhold-account@.service keyhold-program@.service keyhold-finger@.service keyhold-software.service keyhold-android-tee.service)
    configure_file(data/${unit}.in ${unit} @ONLY)
    install(FILES ${CMAKE_CURRENT_BINARY_DIR}/${unit} DESTINATION ${UNIT_DIR})
endforeach()
install(FILES data/keyhold.socket data/keyhold-account.socket data/keyhold-program.socket data/keyhold-finger.socket data/keyhold-software.socket data/keyhold-android-tee.socket DESTINATION ${UNIT_DIR})
configure_file(data/keyhold-first-unlock.service.in keyhold-first-unlock.service @ONLY)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/keyhold-first-unlock.service DESTINATION ${CMAKE_INSTALL_PREFIX}/lib/systemd/user)
install(FILES data/autostart.conf DESTINATION ${CMAKE_INSTALL_PREFIX}/lib/keyhold/autostart.d RENAME 10-default.conf)
install(FILES data/keyhold.tmpfiles DESTINATION ${CMAKE_INSTALL_PREFIX}/lib/tmpfiles.d RENAME keyhold.conf)
install(FILES data/keyhold.conf DESTINATION ${CMAKE_INSTALL_PREFIX}/lib/keyhold)
install(FILES data/pam-configs/keyhold data/pam-configs/keyhold-prepare DESTINATION ${CMAKE_INSTALL_DATADIR}/pam-configs)
install(FILES data/keyhold.pam DESTINATION ${CMAKE_INSTALL_FULL_SYSCONFDIR}/pam.d RENAME keyhold)
install(FILES data/io.github.masterxq.Keyhold1.conf DESTINATION ${CMAKE_INSTALL_DATADIR}/dbus-1/system.d)
install(FILES data/io.github.masterxq.Keyhold1.service DESTINATION ${CMAKE_INSTALL_DATADIR}/dbus-1/system-services)
