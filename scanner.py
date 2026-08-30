import asyncio
import socket

async def check_port(ip, port):
    try:
        # Ağ soketi üzerinden asenkron bağlantı pipeline'ı kuruluyor
        reader, writer = await asyncio.open_connection(ip, port)
        print(f"[+] PORT OPEN: {port} - Vulnerability check initiated.")
        writer.close()
        await writer.wait_closed()
    except:
        pass

async def main():
    target_ip = "192.168.1.1" 
    print(f"[*] SECURE NETSCAN: Initiating structural port scanning on {target_ip}...")
    tasks = [check_port(target_ip, port) for port in range(1, 1024)]
    await asyncio.gather(*tasks)

if __name__ == "__main__":
    asyncio.run(main())
