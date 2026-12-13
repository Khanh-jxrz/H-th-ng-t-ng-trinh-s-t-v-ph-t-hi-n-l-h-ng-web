# Apache httpd 2.4.49 dùng để kiểm chứng CVE-2021-41773 và CVE-2021-42013.
# Bật mod_cgid và cgi-bin theo đúng điều kiện cấu hình được mô tả trong khuyến
# cáo bảo mật chính thức của Apache cho hai CVE này (mod_cgi/mod_cgid được bật
# và thư mục alias như cgi-bin được cấp quyền truy cập).
#
# CHỈ dùng trong môi trường lab cô lập, không triển khai công khai.
FROM httpd:2.4.49

RUN cat >> /usr/local/apache2/conf/httpd.conf <<'EOC'

# ---- Bật cgi-bin phục vụ thực nghiệm CVE-2021-41773 / CVE-2021-42013 ----
LoadModule cgid_module modules/mod_cgid.so
ScriptAlias /cgi-bin/ /usr/local/apache2/cgi-bin/
<Directory "/usr/local/apache2/cgi-bin">
    AllowOverride None
    Options +ExecCGI
    Require all granted
</Directory>
EOC

COPY cgi-bin/test.sh /usr/local/apache2/cgi-bin/test.sh
RUN chmod +x /usr/local/apache2/cgi-bin/test.sh

EXPOSE 80
