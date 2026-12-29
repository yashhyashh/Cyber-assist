
import ipaddress

def analyze_ip(ip):

    ip = ip.strip()

    try:
        address = ipaddress.ip_address(ip)

        if address.is_private:
            risk = "Private"
            score = 0
            message = "This is a private IP address."

        elif address.is_loopback:
            risk = "Loopback"
            score = 0
            message = "This is a loopback IP address."

        elif address.is_global:
            risk = "Public"
            score = 0
            message = "This is a public IP address."

        else:
            risk = "Special"
            score = 0
            message = "This is a special-purpose IP address."

        return {
            "ip": str(address),
            "version": f"IPv{address.version}",
            "risk": risk,
            "score": score,
            "message": message
        }

    except ValueError:
        return {
            "ip": ip,
            "version": "Unknown",
            "risk": "Invalid",
            "score": 0,
            "message": "Invalid IP address."
        }
