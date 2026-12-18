package=liboqs
# Mainline liboqs (open-quantum-safe), Falcon-512 and Dilithium2.
$(package)_version=0.15.0
$(package)_download_path=https://github.com/open-quantum-safe/liboqs/archive/refs/tags
$(package)_file_name=$($(package)_version).tar.gz
$(package)_sha256_hash=3983f7cd1247f37fb76a040e6fd684894d44a84cecdcfbdb90559b3216684b5c

$(package)_cmake_system_linux=Linux
$(package)_cmake_system_mingw32=Windows
$(package)_cmake_system_darwin=Darwin
$(package)_cmake_processor_arm=armv7

define $(package)_build_cmds
	export PATH="$(build_prefix)/bin:$$$$PATH" && \
	mkdir -p build && cd build && \
	command -v $($(package)_ar) >/dev/null && command -v $($(package)_ranlib) >/dev/null && \
	CC="$($(package)_cc)" CXX="$($(package)_cxx)" \
	CFLAGS="$($(package)_cppflags) $($(package)_cflags)" \
	CXXFLAGS="$($(package)_cppflags) $($(package)_cxxflags)" \
	LDFLAGS="$($(package)_ldflags)" \
	cmake -DCMAKE_SYSTEM_NAME=$($(package)_cmake_system_$(host_os)) \
		-DCMAKE_AR="$$$$(command -v $($(package)_ar))" \
		-DCMAKE_RANLIB="$$$$(command -v $($(package)_ranlib))" \
		-DOQS_DIST_BUILD=ON -DCMAKE_SYSTEM_PROCESSOR=$(or $($(package)_cmake_processor_$(host_arch)),$(host_arch)) \
		-DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF -DBUILD_SHARED_LIBS=OFF \
		-DOQS_MINIMAL_BUILD="KEM_ml_kem_768;SIG_falcon_512;SIG_falcon_1024;SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_ml_dsa_87;SIG_slh_dsa_pure_shake_128s;SIG_slh_dsa_pure_shake_128f" \
		-DCMAKE_INSTALL_PREFIX=$(host_prefix) .. && \
	$(MAKE)
endef

define $(package)_stage_cmds
	cd build && $(MAKE) DESTDIR=$($(package)_staging_dir) install
endef
