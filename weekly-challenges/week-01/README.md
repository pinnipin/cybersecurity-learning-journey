# Weekly Cybersecurity Challenge – Week 01

## 1. Challenge Overview
- Challenge name: Python for security analysis
- Date completed: 12/12/2026
- Cybersecurity domain: Security analysis
- Platform: Windows
- Difficulty: Intermediate introductory

### Objective
- Parse structured security logs using Python
- Identify potentially suspicious authentication patterns
- Distinguish a security indicator from definitive evidence of an attack
- Design a simple detection algorithm and explain its limitations

## 2. My Understanding of the Problem
The challenge involves writing a Python script that is able to automatically parse login logs and identify suspicious login behaviour, by analysing failed and successful attempts and their timestamps.

## 3. Investigation and Approach

### Step 1 – Initial Observation
![Initial Observation](evidence/01-initial-observation.png)

Each entry in the log was split nicely into four sections - timestamp, username, ip and status. Each section of the log is separated by ' | '. Some IP addresses make many failed login attempts to the same username, this may be an indicator of a brute-force attack.

### Step 2 – My Plan
Use a Python script to parse the logs into a format easier to work with. Then, manipulate the results, probably using a dictionary, to map the various IP addresses and usernames to number of failed login attempts and whether they managed to successfully log in in the end.

### Step 3 – Initial Solution
![Initial Solution 1](evidence/02-initial-solution.png)

I wrote a function parse_logs(log_file) to make use of the separator found earlier and split the logs into a list of dictionaries line by line.
![Initial Solution 2](evidence/03-initial-solution-2.png)

Then, I wrote a function analyse_logs(records) that makes use of the output from the previous function. This function groups the log output by IP address, and then by username, and stores a list of timestamps for each attempt. 
Then, it checks every successful login and sees if the same IP address and username experienced at least 5 failed login attempts before that, using the datetime library.
Finally, the function only returns the IP addresses and usernames that have had at least 5 failed login attempts. adding a flag for whether they managed to successfully log in afterwards.

### Step 4 – Results
![Initial Results](evidence/04-initial-results.png)

Terminal output shows that 3 different IP addresses were flagged by the function. These IP addresses could be investigated for brute-force activity, but the current functions do not account for how the logs are spread out over time. If someone had 5 failed login attempts across a week, it may be normal. But if these same login attempts were within a few seconds of each other, it would be a whole different story.

## 4. Limitations
I found a few key limitations with my current implementation.
Firstly, the current implementation only flags brute-force attacks, not password spraying attacks. In password spraying attacks, attackers use fewer passwords against a lot of accounts, which may evade the detection criteria for my functions.
Secondly, the functions do not take into account the frequency of login attempts, only the total number of them. Many failed login attempts in quick succession is much more suspicious than the same attempts spread out over a long time.

## 5. Final Solution
I decided to add two more functions that could complement the output of my initial two functions to provide a more well-rounded report of the logs. Both functions also make use of the output of the log parser.

![Final solution 1](evidence/05-final-solution-1.png)

The first function I added was IP_wide_analyse(records). It adds up the total failed login attempts by an IP address, regardless of the target username. While quite simple, it may be useful to detect password spraying. This is able to solve the first key limitation I identified.

![Final solution 2](evidence/06-final-solution-2.png)

The second function I added was IP_wide_rolling_window_alert(records). It has a similar functionality to the first new function. However, instead of outputting the total counts, it tracks how many failed attempts happen within a rolling 60 second window.
I made use of the datetime library to compare timestamps and sort them in chronological order, before subtracting them from each other to check if they fit the window.
Finally, if the count of failed attempts in this window reaches 5, the alert is raised. This is able to solve the second key limitation I identified.

![Final result](evidence/07-final-result.png)

As seen in the terminal output, these functions are able to add more information to help analysts understand the logs better.

## 6. Lessons Learned and Skills Gained
Throughout this challenge, I have learned the importance of having the right algorithms to make sense of logs. While logs contain a large amount of information useful for investigations and response, they can only be turned into actionable results if presented in a useful manner.
I have also learned the importance of combining various algorithms or alert conditions. For example, while one algorithm might be able to flag brute-force attacks but not password spraying, and another algorithm might be the exact opposite, putting these two together ensures both types of attacks can be flagged and responded to.
This challenge has also helped refine my Python skills, teaching me how to better manipulate data and dictionaries, while also introducing me to the datetime library.
I have also learned more about how to approach analysing logs and what key data to look out for.

## 8. Further Exploration
I would like to investigate if similar Python scripts can be written to make sense of other kinds of logs, rather than just authentication logs.
I would also like to explore various ways to solve problems similar to the one in this challenge using more efficient algorithms and implementations.

---
*This write-up documents my independent learning and investigation.
