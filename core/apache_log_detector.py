
import os
import platform

APACHE_LOG_PATHS = {
    "debian": [
        "/var/log/apache2/access.log",
        "/var/log/apache2/other_vhosts_access.log"
    ],
    "redhat": [
        "/var/log/httpd/access_log"
    ],
    "arch": [
        "/var/log/httpd/access_log"
    ],
    "suse": [
        "/var/log/apache2/access.log"
    ]
}

def detect_distro():
    try:
        with open("/etc/os-release") as f:
            data = f.read().lower()
        if "debian" in data or "ubuntu" in data:
            return "debian"
        if "rhel" in data or "centos" in data or "fedora" in data:
            return "redhat"
        if "arch" in data:
            return "arch"
        if "suse" in data:
            return "suse"
    except:
        pass
    return None

def find_apache_access_log():
    distro = detect_distro()
    paths = APACHE_LOG_PATHS.get(distro, [])
    for p in paths:
        if os.path.isfile(p):
            return p
    # fallback: search common locations
    for root in ["/var/log/apache2", "/var/log/httpd"]:
        if os.path.isdir(root):
            for f in os.listdir(root):
                if "access" in f.lower():
                    return os.path.join(root, f)
    return None
