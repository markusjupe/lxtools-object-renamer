Summary: LXTools Object Renamer - rename VLANs, VLAN groups, self IPs and routes on BIG-IP
Name: lxtools-object-renamer
Version: %{_version}
Release: %{_release}
BuildArch: noarch
Group: Development/Tools
License: MIT
Packager: Markus Jupe
URL: https://github.com/markusjupe/lxtools-object-renamer

%description
iApps LX package. Renames TMOS network objects that the Configuration utility
cannot rename (VLAN, VLAN group, self IP, static route) by running delete/create
plus re-pointing of all references in a single atomic iControl REST transaction.
For lab / debug use only.

%define APP_DIR /var/config/rest/iapps/%{name}

%prep
cp -r %{main}/src/* %{_builddir}

%build

%install
rm -rf $RPM_BUILD_ROOT
mkdir -p $RPM_BUILD_ROOT%{APP_DIR}
cp -r %{_builddir}/nodejs $RPM_BUILD_ROOT%{APP_DIR}/
cp -r %{_builddir}/presentation $RPM_BUILD_ROOT%{APP_DIR}/

%post
# Pick up the new REST worker; restnoded only loads nodejs/ at start
bigstart restart restnoded >/dev/null 2>&1 || :

%clean
rm -rf $RPM_BUILD_ROOT

%files
%defattr(-,restnoded,restnoded)
%{APP_DIR}
