#!/bin/bash
# Build the open-appsec attachment module against the nginx bundled with the base image.
set -euo pipefail
: "${OPENRESTY_SHA256:?}" "${ATTACHMENT_REF:?}"
curl -fsSL -o /tmp/openresty.tar.gz "https://openresty.org/download/openresty-${OPENRESTY_VERSION}.tar.gz"
echo "${OPENRESTY_SHA256}  /tmp/openresty.tar.gz" | sha256sum -c -
curl -fsSL -o /tmp/attachment.tar.gz "https://github.com/openappsec/attachment/archive/${ATTACHMENT_REF}.tar.gz"
mkdir -p /src /out /tmp/openresty
tar -xzf /tmp/openresty.tar.gz -C /tmp/openresty --strip-components=1
tar -xzf /tmp/attachment.tar.gz -C /src --strip-components=1
mv /tmp/openresty/bundle/nginx-[0-9]*.[0-9]*.[0-9]* /out/nginx-src
cd /out/nginx-src
# Binary compatibility comes from --with-compat plus the features that change the module ABI
./configure --with-compat --with-threads --with-http_ssl_module --with-http_v2_module --with-http_v3_module \
	--with-http_realip_module --with-http_addition_module --with-http_auth_request_module \
	--with-http_gunzip_module --with-http_gzip_static_module --with-http_secure_link_module \
	--with-http_slice_module --with-http_stub_status_module --with-http_sub_module --with-stream \
	--with-stream_ssl_module --with-stream_realip_module --with-stream_ssl_preread_module --with-cc-opt="-O2 -fPIC"
echo "-O2 -fPIC" >cc_flags.mk
awk '/^ALL_INCS/{f=1} f{print} f && !/\\$/{exit}' objs/Makefile | tr ' \\' '\n\n' |
	grep -v -e '^-I$' -e ALL_INCS -e '^=$' -e '^$' | sed 's/^-I//' >include_paths.mk
cd /src
patch -p1 --fuzz=0 </tmp/fail-closed.patch
cmake -DCMAKE_INSTALL_PREFIX=/out -DCMAKE_BUILD_TYPE=Release .
make -j"$(nproc)" ngx_module osrc_nginx_attachment_util osrc_compression_utils shmem_ipc_2
mkdir /out/lib /out/modules
cp attachments/nginx/ngx_module/libngx_module.so /out/modules/
cp attachments/nginx/nginx_attachment_util/libosrc_nginx_attachment_util.so core/compression/libosrc_compression_utils.so core/shmem_ipc_2/libshmem_ipc_2.so /out/lib/
