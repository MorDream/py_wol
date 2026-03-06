import socket
import struct
import json
import os
import threading
import tkinter as tk
from tkinter import ttk, messagebox
from subprocess import Popen, PIPE

class WOLApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Python 局域网唤醒工具")
        self.root.geometry("500x600")
        
        self.db_path = "devices.json"
        self.devices = self.load_data()
        
        self.setup_ui()

    def setup_ui(self):
        # --- 输入区 ---
        input_frame = ttk.LabelFrame(self.root, text="添加/唤醒设备", padding=10)
        input_frame.pack(fill="x", padx=10, pady=5)

        ttk.Label(input_frame, text="设备名称:").grid(row=0, column=0, sticky="w")
        self.name_entry = ttk.Entry(input_frame)
        self.name_entry.grid(row=0, column=1, sticky="ew", padx=5)

        ttk.Label(input_frame, text="MAC 地址:").grid(row=1, column=0, sticky="w")
        self.mac_entry = ttk.Entry(input_frame)
        self.mac_entry.grid(row=1, column=1, sticky="ew", padx=5)

        btn_send = ttk.Button(input_frame, text="发送唤醒包并保存", command=self.add_and_wake)
        btn_send.grid(row=2, column=0, columnspan=2, pady=10)

        # --- 扫描区 ---
        scan_frame = ttk.LabelFrame(self.root, text="局域网扫描", padding=10)
        scan_frame.pack(fill="x", padx=10, pady=5)
        
        self.scan_btn = ttk.Button(scan_frame, text="开始扫描局域网设备", command=self.start_scan_thread)
        self.scan_btn.pack(fill="x")
        self.progress = ttk.Progressbar(scan_frame, mode='determinate')
        self.progress.pack(fill="x", pady=5)
        self.status_label = ttk.Label(scan_frame, text="就绪", foreground="gray")
        self.status_label.pack()

        # --- 列表区 ---
        list_frame = ttk.LabelFrame(self.root, text="已保存设备 (双击唤醒)", padding=10)
        list_frame.pack(fill="both", expand=True, padx=10, pady=5)

        self.tree = ttk.Treeview(list_frame, columns=("Name", "MAC"), show="headings")
        self.tree.heading("Name", text="设备名称")
        self.tree.heading("MAC", text="MAC 地址")
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<Double-1>", self.on_double_click)

        self.refresh_list()

    # --- 核心逻辑：发送魔术包 ---
    def send_magic_packet(self, mac):
        try:
            # 格式化 MAC 地址
            if "-" in mac: mac = mac.replace("-", ":")
            hw_addr = bytes.fromhex(mac.replace(":", ""))
            # 构造魔术包：6个FF + 16次MAC
            packet = b'\xff' * 6 + hw_addr * 16
            
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                s.sendto(packet, ('255.255.255.255', 9))
            return True
        except Exception as e:
            print(f"发送失败: {e}")
            return False

    def add_and_wake(self):
        name = self.name_entry.get()
        mac = self.mac_entry.get()
        if not name or not mac:
            messagebox.showwarning("提示", "请输入名称和MAC地址")
            return
        
        if self.send_magic_packet(mac):
            self.devices[mac] = name
            self.save_data()
            self.refresh_list()
            messagebox.showinfo("成功", f"魔术包已发送至 {name}")

    # --- 核心逻辑：扫描局域网 (ARP 方式) ---
    def start_scan_thread(self):
        self.scan_btn.config(state="disabled")
        threading.Thread(target=self.scan_network, daemon=True).start()

    def scan_network(self):
        # 获取本机 IP 前缀 (简单处理)
        local_ip = socket.gethostbyname(socket.gethostname())
        ip_prefix = ".".join(local_ip.split('.')[:-1]) + "."
        
        self.status_label.config(text="正在扫描 1-254 端口...")
        found_count = 0
        
        # 并发扫描以提高效率
        for i in range(1, 255):
            target_ip = ip_prefix + str(i)
            # 使用系统的 ping 命令 (Windows 为 -n 1)
            proc = Popen(['ping', '-n', '1', '-w', '100', target_ip], stdout=PIPE, stderr=PIPE)
            proc.wait()
            
            if proc.returncode == 0:
                # 尝试从 ARP 表获取 MAC (Windows 命令: arp -a IP)
                arp_proc = Popen(['arp', '-a', target_ip], stdout=PIPE, stderr=PIPE)
                out, _ = arp_proc.communicate()
                out_str = out.decode('gbk', errors='ignore')
                
                # 简单的正则或字符串查找提取 MAC
                for line in out_str.splitlines():
                    if target_ip in line:
                        parts = line.split()
                        if len(parts) >= 2:
                            mac = parts[1].replace('-', ':').upper()
                            self.root.after(0, self.update_scan_result, f"发现: {target_ip}", mac)
                            found_count += 1
            
            self.root.after(0, lambda v=i: self.progress.config(value=(v/254)*100))
        
        self.root.after(0, lambda: self.status_label.config(text=f"扫描完成，发现 {found_count} 个设备"))
        self.root.after(0, lambda: self.scan_btn.config(state="normal"))

    def update_scan_result(self, name, mac):
        if mac not in self.devices:
            self.devices[mac] = name
            self.refresh_list()

    # --- 数据持久化 ---
    def load_data(self):
        if os.path.exists(self.db_path):
            with open(self.db_path, 'r') as f: return json.load(f)
        return {}

    def save_data(self):
        with open(self.db_path, 'w') as f: json.dump(self.devices, f)

    def refresh_list(self):
        for item in self.tree.get_children(): self.tree.delete(item)
        for mac, name in self.devices.items():
            self.tree.insert("", "end", values=(name, mac))

    def on_double_click(self, event):
        item = self.tree.selection()[0]
        name, mac = self.tree.item(item, "values")
        if self.send_magic_packet(mac):
            messagebox.showinfo("唤醒", f"已向 {name} 发送信号")

if __name__ == "__main__":
    root = tk.Tk()
    app = WOLApp(root)
    root.mainloop()