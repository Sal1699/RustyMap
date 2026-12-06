// @name: old-openssh
// @description: Flag SSH banners advertising versions with known pre-auth issues
// @category: ssh
// @severity: high
// @tags: ssh, openssh, banner
// @cve: CVE-2018-15473, CVE-2016-10009, CVE-2016-10010
// @references: https://www.openssh.com/security.html
for p in host.ports {
    if p.state != "open" { continue; }
    if p.port != 22 { continue; }
    let svc = p.service;
    if type_of(svc) != "map" { continue; }
    let banner = svc.banner;
    if type_of(banner) != "string" { continue; }

    // regreSSHion (CVE-2024-6387) — OpenSSH 8.5p1 .. 9.7p1
    if banner.contains("OpenSSH_8.5") || banner.contains("OpenSSH_8.6")
        || banner.contains("OpenSSH_8.7") || banner.contains("OpenSSH_8.8")
        || banner.contains("OpenSSH_8.9") || banner.contains("OpenSSH_9.0")
        || banner.contains("OpenSSH_9.1") || banner.contains("OpenSSH_9.2")
        || banner.contains("OpenSSH_9.3") || banner.contains("OpenSSH_9.4")
        || banner.contains("OpenSSH_9.5") || banner.contains("OpenSSH_9.6")
        || banner.contains("OpenSSH_9.7") {
        // Distro banners (Ubuntu-/Debian-/FreeBSD-) carry the upstream version
        // even after the fix is backported, so the version alone is not proof
        // of vulnerability — downgrade to medium. (RHEL/CentOS carry no suffix
        // yet also backport; the full fix comes in 3.3.)
        let has_distro = banner.contains("Ubuntu") || banner.contains("Debian")
            || banner.contains("FreeBSD");
        if has_distro {
            findings.push(#{
                severity: "medium",
                port: 22,
                message: `OpenSSH ${banner}: upstream version in the regreSSHion range (CVE-2024-6387), but the distro suffix suggests a possible backport — verify the vendor advisory`
            });
        } else {
            findings.push(#{
                severity: "critical",
                port: 22,
                message: `regreSSHion candidate (${banner}) — patch to OpenSSH 9.8+`
            });
        }
    }
    // Username enumeration era (≤7.6)
    else if banner.contains("OpenSSH_7.0") || banner.contains("OpenSSH_7.1")
        || banner.contains("OpenSSH_7.2") || banner.contains("OpenSSH_7.3")
        || banner.contains("OpenSSH_7.4") || banner.contains("OpenSSH_7.5")
        || banner.contains("OpenSSH_7.6") {
        findings.push(#{
            severity: "medium",
            port: 22,
            message: `OpenSSH ≤7.6 (${banner}) — vulnerable to username enumeration`
        });
    }
    // Anything pre-7 is just old
    else if banner.contains("OpenSSH_4.") || banner.contains("OpenSSH_5.") || banner.contains("OpenSSH_6.") {
        findings.push(#{
            severity: "high",
            port: 22,
            message: `Very old SSH (${banner}) — multiple known issues, upgrade`
        });
    }
}
