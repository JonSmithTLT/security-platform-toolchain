Name: harbour-ledger-devel
Version: 3.1
Release: 1
Summary: Header of the invented ledger
License: MIT
BuildArch: noarch

%description
Only the packages of the invented company have this header.

%install
mkdir -p %{buildroot}/usr/include/harbour-ledger
echo '#define LEDGER_START 7' > %{buildroot}/usr/include/harbour-ledger/ledger.h

%files
/usr/include/harbour-ledger
