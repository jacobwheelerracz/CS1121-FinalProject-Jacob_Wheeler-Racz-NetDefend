# CS1121-FinalProject-Jacob_Wheeler-Racz-NetDefend
NetDefend is a simulator to map out networks and devices, routers, and the connections on those networks assigning risk to each device. Least risk paths for devices can be found as well as the reach ability. Compromised devices are marked and alerts are sent for them, good for seeing if an attack can reach a certain asset based on risk weight.

**Disclaimer** 

Program comes with same network and connections. Remove all devices then add your own. Sample network for learning how to use menu and learn the outputs.

**What it can do**

Build a network
Check reachability
Find exposure
Find the lowest-risk path
Process security alerts
Find network segments: Split network into segments
Sort and search
Save and load: Network files
Activity log


**How to compile**

Put NetDefendMain.cpp in a folder named NetDefend, open a terminal in that folder, and run:

g++ -std=c++17 -Wall -o netdefend NetDefendMain.cpp


**How to run**

run: NetDefend (Windows)- Brings up menu to operate.
run(optional): NetDefend --load FILENAME.txt(plain text file)- Uploads a user created sample network with routers, devices, and alerts.


**Network Files Example**

Devices: (DEVICE id name type risk)
DEVICE 1 Router-A router 3
DEVICE 2 Web-1 server 6
DEVICE 3 Laptop-1 computer 5

Connections: (LINK nameA nameB weight)
LINK Router-A Web-1 2
LINK Router-A Laptop-1 4

Optional: mark a device compromised (COMPROMISED name), or add a pending alert (ALERT name severity message)
COMPROMISED Laptop-1
ALERT Web-1 8 Suspicious login attempt

*Loading a file replaces the current network and clears the undo history.
*Compromised devices are skipped by reachability

