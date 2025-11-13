# ARP Protocol Analysis & Network Behavior Study Project

## 📌 Overview
This project is a **network-analysis study tool** designed for understanding how ARP (Address Resolution Protocol) works at Layer 2, how Ethernet frames travel inside a LAN, and how devices maintain ARP tables in order to communicate on a shared network segment.

The project focuses on:
- Observing ARP requests and replies  
- Understanding the ARP table update mechanisms  
- Monitoring directed Ethernet frames  
- Studying packet flow between a host and its default gateway  
- Learning how network stacks behave when traffic paths are modified  

⚠️ **This project is for educational and research purposes only and must be used exclusively inside a private, isolated lab environment on devices that you own.**

---

## 📘 Learning Goals
This study tool was built to help students understand:

### 🧩 1. How ARP Works
- Why ARP is required in IPv4 networks  
- How hosts discover MAC addresses belonging to IP addresses  
- How ARP caches entries to improve performance  
- What happens when ARP entries change or expire  

### 🧩 2. Behavior of Layer 2 Frames
- How Ethernet frames are constructed  
- The role of source MAC, destination MAC, and EtherType  
- How switches forward frames inside a broadcast domain  
- Why broadcast and unicast behave differently  

### 🧩 3. Packet Forwarding Concepts
- How a host decides which interface to use  
- How Linux selects a route and a default gateway  
- How network stacks behave when ARP mappings are modified  
- Observing forwarded packets with Scapy’s sniffing capabilities  

### 🧩 4. Monitoring Traffic for Study
The tool listens to frames related to the target host and gateway to analyze:
- Direction of packets  
- MAC-level relationships  
- How traffic flows through the local LAN segment

No traffic is modified at the protocol level — this is strictly for **analysis and educational observation** inside a private lab.

---

## 🏗️ Main Components (High-Level Description)

### **Interface & Gateway Detection**
The program identifies:
- Which network interface will be used to reach a given IP  
- The gateway assigned to that interface  
- The local MAC address bound to that interface  

### **ARP Table Inspection**
The program queries ARP information by:
- Broadcasting ARP requests  
- Collecting ARP replies  
- Mapping IP addresses to MAC addresses  
- Understanding changes in neighbor tables  

### **Traffic Observation**
Using `scapy.sniff()`, the tool:
- Observes specific L2 frames  
- Logs and analyzes packet direction  
- Studies communication between a host and a router  

---

## ⚙️ Requirements
- Python 3  
- Linux environment  
- Root privileges (required by any Scapy-based L2 analysis tool)  
- The following libraries:
  - `scapy`
  - `socket`
  - `threading`

Install Scapy (if not installed):

```bash
sudo apt install python3-scapy
```

---

## 🔒 Ethical & Legal Notes
- This project is **strictly educational**.  
- Use **only inside isolated lab networks** that you fully own.  
- Never use any ARP-related tools on networks without explicit authorization.  
- Modifying ARP tables on devices you do not own is prohibited.  
- Understanding ARP behavior is essential for cyber defense, networking, and security research — but misuse is illegal.  

---

## 📚 What You Can Learn With This Project
- Deep understanding of IPv4 neighbor discovery  
- Layer 2 traffic flow in switched networks  
- How hosts choose outbound interfaces and gateways  
- Observing ARP behavior during communication  
- How broadcast domains work in small LANs  
- Practical lab experience for students of cybersecurity and networking  

---

## 🧪 Suggested Lab Exercises

1. **Observe ARP Requests**
   - Ping a device and view its ARP resolution process.
2. **Analyze ARP Cache Behavior**
   - Check how long entries stay valid.
3. **Study Frame Direction**
   - Observe how unicast packets travel between host and gateway.
4. **Monitor Default Gateway Traffic**
   - Identify which packets are routed outside the LAN.
5. **Evaluate Interface Selection**
   - Test multiple NICs and see how Linux chooses routes.

---

## 🧾 License
This project is intended solely for **non-commercial educational research**.
