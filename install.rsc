# More details at https://github.com/neosoft/mikrotik-md-iplist
# Script to update the MD list
/system script add name="update-md-ips" policy=ftp,read,write,test comment="Update MD IPs" source={:do {
  :log info "Download MD IP list";
  /tool fetch url="https://raw.githubusercontent.com/neosoft/mikrotik-md-iplist/main/md-ips-v4.rsc" mode=https check-certificate=yes-without-crl dst-path=md-ips-v4.rsc;
  :log info "Remove current MD IPs";
  /ip firewall address-list remove [find where list="md-ips"];
  :log info "Import newest MD IPs";
  /import file-name=md-ips-v4.rsc;
} on-error={
  :log error "MD IPs: download failed, list left unchanged"
  :error "Download failed"
}}

# Initialize the scheduler with the script
/system scheduler
add interval=1d name="update-md-ips" start-date=Jan/01/2000 start-time=00:10:00 on-event=update-md-ips policy=ftp,read,write,test comment="Update MD IPs"
