Name:           nae
Version:        0.1.0
Release:        1%{?dist}
Summary:        Dead-simple web server and reverse proxy

License:        MIT
URL:            https://github.com/sameepkat/nae
Source0:        https://github.com/sameepkat/nae/releases/download/v%{version}/%{name}-%{version}.tar.gz

BuildRequires:  clang
BuildRequires:  make
BuildRequires:  openssl-devel
BuildRequires:  libnghttp2-devel

Requires:       openssl-libs
Requires:       libnghttp2
Recommends:     certbot

%description
Serve static sites, connect domains, and proxy local apps with one-line config.

%prep
%autosetup

%build
%make_build

%install
rm -rf %{buildroot}
make install DESTDIR=%{buildroot} PREFIX=%{_prefix}

%files
%{_bindir}/nae
%{_mandir}/man1/nae.1*

%changelog
* Fri Dec 25 2026 sameepkat <sameepkat@users.noreply.github.com> - 0.1.0-1
- Initial RPM package for nae 0.1.0
