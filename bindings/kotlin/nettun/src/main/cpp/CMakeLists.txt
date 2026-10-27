cmake_minimum_required(VERSION 3.22)
project(nettun_jni C)

# libnettun.so comes from `cargo ndk ... -o nettun/src/main/jniLibs`. Link it by name so
# the JNI library records DT_NEEDED "libnettun.so", not a build-time path.
add_library(nettun_jni SHARED nettun_jni.c)
target_include_directories(nettun_jni PRIVATE ${NETTUN_INCLUDE})
target_link_directories(nettun_jni PRIVATE ${CMAKE_SOURCE_DIR}/../jniLibs/${ANDROID_ABI})
target_link_libraries(nettun_jni nettun log)
