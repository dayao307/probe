%global probe_root /opt/probe
%global __provides_exclude_from ^/opt/probe/lib/.*$
%global __requires_exclude ^lib(rte_[[:alnum:]_]+|ndpi|yyjson|yara|rdkafka|hs|pcap|pcre2-8)[.]so([.][^ (]+)?([(].*[)])?$
%{!?_unitdir:%global _unitdir /usr/lib/systemd/system}
%global _build_id_links none
%global debug_package %{nil}

Name:           probe
Version:        0.1.0
Release:        1%{?dist}
Summary:        旁路网络安全探针
License:        Proprietary and BSD-3-Clause and BSD-2-Clause and MIT and LGPL-3.0-only
ExclusiveArch:  x86_64 aarch64
Source0:        %{name}-%{version}.tar.gz
Requires:       bash, coreutils, python3, rpm, systemd, tar, util-linux

%ifarch x86_64
%package offline
Summary:        探针 x86 离线处理
Requires:       %{name}%{?_isa} = %{version}-%{release}

%description offline
离线任务调度及原生 PCAP 回扫引擎。
%endif

%description
旁路探针数据面、控制面及分析工具，含 systemd 单元和部署辅助脚本。

%prep
%setup -q

%build
# 发行构建机按部署说明预装固定版本的 SDK；不在 rpmbuild 内下载或安装系统软件。
bash deploy/rpm/build-payload.sh build "%{_target_cpu}" "%{?_probe_smoke}"

%install
bash deploy/rpm/build-payload.sh install "%{buildroot}" "%{_unitdir}"

%files
%license .rpm-payload/licenses/*
%dir %{probe_root}
%dir %{probe_root}/bin
%dir %{probe_root}/libexec
%{probe_root}/bin/probe-dp
%{probe_root}/bin/probe-ctl
%{probe_root}/bin/probe-ana
%{probe_root}/bin/probe-xdr-up
%{probe_root}/bin/probe-cli
%{probe_root}/bin/probe-host-setup
%{probe_root}/bin/probe-db-init
%{probe_root}/bin/probe-program-hook
%{probe_root}/bin/probe-uninstall
%{probe_root}/libexec/probe-dp
%{probe_root}/libexec/probe-ctl
%{probe_root}/libexec/probe-ana
%{probe_root}/libexec/probe-xdr-up
%{probe_root}/lib
%{probe_root}/share
%{_unitdir}/probe-dp@.service
%{_unitdir}/probe-ctl.service
%{_unitdir}/probe-ana.service
%{_unitdir}/probe-mgmt.slice
%{_unitdir}/probe-mgmt-db.slice
%dir %{_sysconfdir}/probe
%dir %{_sysconfdir}/probe/dp

%ifarch x86_64
%files offline
%{probe_root}/bin/probe-offline
%{probe_root}/bin/probe-offline-replay
%{probe_root}/libexec/probe-offline
%{probe_root}/libexec/probe-offline-replay
%endif
