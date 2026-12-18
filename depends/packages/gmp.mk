package=gmp
# GMP is required by MPFR, which is in turn required by the in-tree
# Raccoon-G-44 Gaussian sampler under src/raccoon_g/gaussian.c. It is only
# fetched/built when RACCOON_G=y is passed to the depends top-level Makefile.
$(package)_version=6.3.0
$(package)_download_path=https://ftp.gnu.org/gnu/gmp
$(package)_file_name=$(package)-$($(package)_version).tar.xz
$(package)_sha256_hash=a3c2b80201b89e68616f4ad30bc66aee4927c3ce50e33929ca819d5c43538898

define $(package)_set_vars
$(package)_config_opts=--enable-shared --disable-static --enable-cxx=no
$(package)_config_opts+=--with-pic
# GMP's libtool misidentifies the MinGW import library when C++ detection
# is skipped, producing an import archive in place of the DLL.
$(package)_config_opts_mingw32=--enable-cxx --build=$(build)
$(package)_config_env=CC_FOR_BUILD=$(build_CC)
endef

define $(package)_config_cmds
  $($(package)_autoconf)
endef

define $(package)_build_cmds
  $(MAKE)
endef

define $(package)_stage_cmds
  $(MAKE) DESTDIR=$($(package)_staging_dir) install && \
  mkdir -p $($(package)_staging_prefix_dir)/share/licenses/gmp && \
  cp COPYING* $($(package)_source) $($(package)_staging_prefix_dir)/share/licenses/gmp/
endef
