%{!?of_soname:%global of_soname libavcodec.so.62}
%{!?of_payload_dir:%global of_payload_dir %{_libdir}}
%{!?of_link_policy:%global of_link_policy explicit-off}
%{!?of_lld_sha256:%global of_lld_sha256 unset}
%{!?of_verify_warnings_on_host:%global of_verify_warnings_on_host 0}
%global debug_package %{nil}
%global __os_install_post %{nil}
Name: orderfile-layout
Version: 0.1.0
Release: 1
Summary: Sealed ARM32 orderfile replay evidence
License: LGPL-2.1-or-later
Source0: release-inputs.tar
Source1: startup.order
Source2: INPUTS.sha256
Source3: BASELINE_ELF.sha256
ExclusiveArch: armv7l
BuildRequires: clang
BuildRequires: llvm
BuildRequires: binutils
BuildRequires: tar

%description
Verifiable replay of a sealed product release link.

%package baseline
Summary: Frozen product baseline for link replay
%description baseline
Codec-only reference payload, byte-matched to the frozen baseline.

%package candidate
Summary: Startup-ranked product library from the same frozen link inputs
%description candidate
Codec-only payload for isolated comparison with the frozen baseline.

%prep
%setup -c -T
(cd '%{_sourcedir}' && sha256sum -c INPUTS.sha256)
tar -xf '%{SOURCE0}'
test "$(find . -maxdepth 2 -name response.txt -type f | wc -l)" = 1

%build
cd "$(dirname "$(find . -maxdepth 2 -name response.txt -type f)")"
ld.lld --version | grep -F '22.1.8'
sha256sum "$(command -v ld.lld)" > lld.sha256
if test '%{of_lld_sha256}' != unset; then
  grep -q "^%{of_lld_sha256}  " lld.sha256
fi
layout_options='(^|[[:space:]"])-{1,2}(icf|call-graph-profile-sort|irpgo-profile|bp-startup-sort|bp-compression-sort)'
case '%{of_link_policy}' in
explicit-off)
  grep -q -- --call-graph-profile-sort=none response.txt
  grep -q -- --icf=none response.txt
  if grep -E -- "$layout_options" response.txt | grep -v -Ex -- '--icf=none|--call-graph-profile-sort=none'; then exit 1; fi
  ;;
captured-defaults)
  test '%{of_lld_sha256}' != unset
  if grep -E -- "$layout_options" response.txt; then exit 1; fi
  ;;
*) exit 1 ;;
esac
if grep -q -- --symbol-ordering-file response.txt; then exit 1; fi
mkdir baseline candidate
cp '%{SOURCE1}' startup.order
base_start=$(date +%%s%%N)
ld.lld @response.txt --no-demangle -Map=baseline/link.map -o baseline/%{of_soname}
base_end=$(date +%%s%%N)
(cd baseline && sha256sum -c '%{SOURCE3}')
candidate_start=$(date +%%s%%N)
ld.lld @response.txt --no-demangle --symbol-ordering-file=startup.order -Map=candidate/link.map \
  --reproduce=candidate-link.tar -o candidate/%{of_soname} >candidate/link.log 2>&1
candidate_end=$(date +%%s%%N)
printf 'baseline_ns=%s\ncandidate_ns_with_reproducer=%s\n' "$((base_end-base_start))" \
  "$((candidate_end-candidate_start))" > link-timing.txt
# A quarantine build retains diagnostic RPMs for host validation before any publication.
if test '%{of_verify_warnings_on_host}' != 1; then
  if grep -Ei 'warning:.*(order|undefined)' candidate/link.log; then exit 1; fi
fi

%install
cd "$(dirname "$(find . -maxdepth 2 -name response.txt -type f)")"
install -Dm755 baseline/%{of_soname} %{buildroot}%{of_payload_dir}/orderfile-baseline/%{of_soname}
install -Dm755 candidate/%{of_soname} %{buildroot}%{of_payload_dir}/orderfile-candidate/%{of_soname}
install -Dm644 baseline/link.map %{buildroot}%{_datadir}/orderfile-layout/baseline.map
install -Dm644 candidate/link.map %{buildroot}%{_datadir}/orderfile-layout/candidate.map
install -Dm644 candidate/link.log %{buildroot}%{_datadir}/orderfile-layout/candidate.log
install -Dm644 candidate-link.tar %{buildroot}%{_datadir}/orderfile-layout/candidate-link.tar
install -Dm644 startup.order %{buildroot}%{_datadir}/orderfile-layout/startup.order
install -Dm644 link-timing.txt %{buildroot}%{_datadir}/orderfile-layout/link-timing.txt
install -Dm644 lld.sha256 %{buildroot}%{_datadir}/orderfile-layout/lld.sha256

%files
%{_datadir}/orderfile-layout/

%files baseline
%{of_payload_dir}/orderfile-baseline/

%files candidate
%{of_payload_dir}/orderfile-candidate/
