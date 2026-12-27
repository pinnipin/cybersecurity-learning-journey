# Weekly Cybersecurity Challenge – Week 02

## 1. Challenge Overview
- Challenge name: Networking Fundamentals and Network Security
- Date completed: 19/12/2026
- Cybersecurity domain: Network Security
- Platform: Windows
- Difficulty: Beginner–Intermediate

### Objectives
- Understand how devices communicate on a network and across networks
- Learn about common network ports and protocols
- Write a Python program to perform basic analysis on a network log
- Analyse a suspicious network event

## 2. Challenges

### 2.1 Networking Fundamentals

Covered fundamental networking concepts through a series of knowledge-check exercises.

**Topics included:**
- IP addressing and subnet identification
- Subnet masks and CIDR notation
- Basic network communication
- Default gateways


### 2.2 Analysing Suspicious Network Connections
I analysed a series of network connections shown below:

![Network Activity 1](evidence/01-network-activity-1.png)

**Analysis:**
- DNS query over port 53 and HTTPS connections over port 443 appear normal.
- Repeated HTTPS connections can be legitimate behaviour.
- Connection to port 4444 may be suspicious.
- Packet capture analysis and endpoint log analysis are needed before a final verdict can be made.

**Key Takeaway:**

It is important to correlate evidence from various sources before coming to conclusions during investigations

### 2.3 Python Network Log Analysis
I wrote a simple Python program to analyse a network log shown below:

![Network log](evidence/02-initial-observation.png)

**Observations:**
- Each entry in the network log is stored in a separate dictionary
- Source and destination IP addresses and destination ports are provided in the log

**My Plan:**
- Use a dictionary to count source IP addresses and identify large amounts of outbound connections
- Use a dictionary to count destination ports and identify repeated ports

**Solution:**

![Solution-1](evidence/03-solution-1.png)

I wrote a function analyse_traffic(traffic) that iterates through the traffic log and counts source IP addresses and destination ports.

![Solution-2](evidence/04-solution-2.png)

Then, I wrote another function generate_report(src_IPs, dst_ports) that takes in the output from the first function. This function identifies potentially suspicious network activity based on the indicators identified earlier and prints a simple report.

![Result](evidence/05-result.png)

Terminal output shows a source IP address was successfully flagged for high volumes of outbound connections. Two destination ports were also identified as appearing repeatedly . However, the current implementation only performs very basic analysis on the input log and is unable to identify attacks on its own. A more advanced intrusion detection system would be needed in order to achieve this goal.

**Key Takeaway:**

Repeated connections from a source IP address or to a destination port could be suspicious. However, more evidence, including the timeframe, connection frequency, transmission content and endpoint analysis is needed to make a proper verdict. It is important for different log sources to work together in order to provide accurate and usable evidence for investigations.

### 2.4 Investigative Exercise
I analysed a series of network connections shown below:

![Network Activity 2](evidence/06-network-activity-2.png)

**Analysis:**
- DNS query and HTTPS connections over port 443 appear normal.
- Connection to port 4444 may be suspicious.

**Hypothesis:**

A web page may have downloaded malware onto the victim's workstation, which subsequently initiated a connection to port 4444 for potential command-and-control (C2) communication.

**Alternate possibilities:**
- A legitimate application may be using port 4444
- An authorised internal testing tool could be being used

**Possible actions to be taken:**

Analyse packet captures, process/file creation logs, firewall logs and destination IP reputation. If the activity is confirmed to be malicious, the destination IP should be blocked and the affected workstation should be quarantined. Preserve relevant evidence. Then, remove malicious files/processes from the machine. Finally, conduct recovery if necessary.

**Key Takeaway:**

Different events can be connected or isolated from each other. Further investigation is required to tell the difference. Correlation with various log sources is often needed during investigations.


## 3. Lessons Learned and Key Takeaways
Throughout this challenge, I have learned how various devices communicate within and between networks. I have also learned the importance of network logs and the role they can play in investigations.
However, I have also learned that a single log on its own is usually not enough to complete an investigation, and correlation between various logs and sources is often necessary. Various domains in cybersecurity are often interconnected although they may initially appear distinct.

## 4. Further Exploration
I would like to learn more about Intrusion Detection Systems (IDS) and Intrusion Prevention Systems (IPS) and how they work. I would also like to attempt using Python to create a simple IDS or IPS in the future.

---
*This write-up documents my independent learning and investigation.
