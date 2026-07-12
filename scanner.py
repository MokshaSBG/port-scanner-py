import socket
from queue import Queue
import threading

print_lock = threading.Lock()
port_queue=Queue()
results_lock = threading.Lock()
scan_results = []

COMMON_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 3306: "MySQL", 3389: "RDP", 8080: "HTTP-Proxy",
}

def identify_service(port, banner):
    name = COMMON_SERVICES.get(port,banner)

    if banner and banner!= "No Banner":
        b = banner.lower()
        if "ssh" in b : name = "SSH"
        elif "http" in b: name = "HTTP"
        elif "ftp" in b: name = "FTP"
        elif "smtp" in b: name = "SMTP"

    return name

def grab_banner(sock):
    try:
        sock.settimeout(2)
        banner = sock.recv(1024).decode('utf-8',errors='ignore').strip()
        return banner or "No Banner"
    except Exception as e:
        return f"Error:{str(e)}"

def scan_port(host, port):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1)
        if s.connect_ex((host, port))==0:
            banner=grab_banner(s)
            s.close()
            return True,banner
        s.close()
        return False,None
    except Exception:
        return False,None

def worker(host):
    while not port_queue.empty():
        port=port_queue.get()
        result,banner=scan_port(host,port)

        if result:
            service = identify_service(port, "Unknown")

            with results_lock:
                scan_results.append({
                    "port": port,
                    "status": "Open",
                    "service": service,
                    "banner": banner,
                })

            with print_lock:
               print(f"[+]Port {port} open\n Service: {service}\n {banner}")
        port_queue.task_done()

def scan_range(host,top_n,num_threads=100):
    for port in range (1,top_n+1):
        port_queue.put(port)

    threads=[]

    for _ in range (num_threads):
        t=threading.Thread(target=worker,args=(host,),daemon=True)
        t.start()
        threads.append(t)

    for t in threads:
        t.join()


# Test
scan_range("scanme.nmap.org",1000)
#print(scan_port("scanme.nmap.org", 80))   # True
#print(scan_port("scanme.nmap.org", 9999)) # False