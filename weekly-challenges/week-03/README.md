# Weekly Cybersecurity Challenge – Week 03

## 1. Challenge Overview
- Challenge name: Hashing and File Integrity
- Date completed: 27/12/2026
- Cybersecurity domain: Cryptography and defensive security
- Platform: Windows
- Difficulty: Intermediate

### Objectives
- Differentiate hashing, encryption and encoding
- Learn about cryptographic hash functions
- Write a Python program to detect modified, missing and newly introduced files through hashing
- Understand the limitations of hash-based integrity monitoring

## 2. Challenges

### 2.1 Hashing Fundamentals

Covered fundamental hashing concepts through a series of knowledge-check exercises.

**Topics included:**
- Cryptographic hashing fundamentals
- Avalanche effect and determinism
- Hashing versus encryption
- Integrity and authenticity
- Limitations of hash verification


### 2.2 Python hash-based integrity monitoring
I wrote a simple Python program to monitor file integrity through SHA-256 hashing:

![Baseline](evidence/01-baseline.png)

![Snapshot](evidence/02-snapshot.png)

**Observations:**
- SHA-256 hash baseline is stored in baseline.json
- Target files are stored in the snapshot directory

**My Plan:**
- Use the json library to load the trusted baseline
- Store the expected files and hashes in a dictionary
- Enumerate files in the snapshot directory
- Calculate the SHA-256 hash of each file and check against the baseline
- Classify every relevant file

**Initial Solution:**

![Initial Solution-1](evidence/03-initial-solution-1.png)

I wrote a function check_hashes(json_path, target_dir) that iterates through the target directory and computes the SHA-256 hash of each file. This function then categorises all of the files by comparing them with the baseline and returns the output as a dictionary

![Initial Solution-2](evidence/04-initial-solution-2.png)

Then, I wrote another function generate_report(findings) that takes in the output from the first function. It prints out the file name, classification and summary for each file that was monitored.

![Initial Result](evidence/05-initial-result.png)

Terminal output shows 2 unchanged files, 1 modified file, 1 missing file and 1 new file were successfully identified by the program.

**Limitations:**

I found a few key limitations with my current implementation. Firstly, files are encoded and decoded by my first function before hashing, which may unintentionally change the content of the files if they do not happen to contain UTF-8 encoded text. Secondly, the function currently loads the entire contents of a file into memory, which would result in excessive memory consumption for larger files. The current function also treats every item in the target directory as an openable file, which may cause issues if it encounters a subdirectory. Finally, the report could also benefit from an added summary especially since individual details would be hard to monitor across a lot more files.

**Final Solution:**

I decided to modify both functions to solve some of the issues identified above.

![Final solution-1](evidence/06-final-solution-1.png)

The check_hashes(json_path, target_dir) function now checks if each item is a directory using file.is_dir() and skips it if the condition returns True. This avoids possible errors when attempting to open directories as files. However, it is important to note that the current implementation only monitors files in the immediate target directory and does not recursively monitor subdirectories.The new function also uses Python's binary read mode to read the files instead of encoding and decoding them, preserving the original bytes. Hashes are also computed incrementally, which splits files into 64KiB chunks to limit memory cost.

![Final solution-2](evidence/07-final-solution-2.png)

The generate_report(findings) function now provides an aggregate summary together with individual details.

![Final result](evidence/08-final-result.png)

As seen in the final output, this could provide analysts monitoring thousands of files with a quick summary to get an idea of the findings.

**Key Takeaway:**

Even slight modifications to a file will overwhelmingly likely produce a different SHA-256 digest, allowing changes to be detected against a trusted baseline. However, it is unable to identify the cause or time of the changes, or whether they are legitimate. It also relies on the baseline being trusted and accurate, making it vulnerable to unauthorised modifications or inaccuracies in the baseline.


### 2.3 Investigative Exercise
I analysed a timeline of events shown below:

![Timeline](evidence/09-timeline.png)

The integrity monitoring findings are as follows:

![Findings](evidence/10-integrity-findings.png)

**Analysis:**
- Modifications to service.conf, the missing schedule.ini file and the new diagnostics.txt file are all worth investigating
- The most suspicious finding that should be prioritised is the missing schedule.ini file

**Reasoning:**

It is expected for service configurations to be modified during maintenance procedures, and it makes sense for a diagnostics file to be created to document maintenance findings. However, the missing schedule.ini file is not easily explainable.

**Possible actions to be taken:**

Check if configuration maintenance has been scheduled/approved at this time, and check which files were modified during the actual maintenance procedure. Ask the administrator for a summary of the maintenance. Check for any other connections during this time or process creations.

**Limitations:**

If the integrity monitoring baseline itself has been modified or is untrustworthy, all of the findings shouldn't be trusted. It may falsely flag legitimate files that were unchanged or approve modified or new files without alerting anyone. The program also cannot identify who modified a file or when it was modified

**Application:**

My integrity monitoring tool can be incorporated into a larger intrusion detection system by allowing different observations to be correlated. For example, if a file is recently found to be created or modified, and an associated process later initiated a connection to an unfamiliar external IP address, this may be worth investigating

**Key Takeaway:**

Integrity monitoring findings are usually insufficient on their own to tell if events are legitimate or malicious. However, they can help by complementing existing findings from other sources to assist investigations.


## 3. Lessons Learned and Key Takeaways
Throughout this challenge, I have learned how hashes can be used to verify file integrity against a trusted baseline. I have also learned how to use Python to compute hashes and check target files against existing baselines.
However, I have also learned that hash-based integrity checking has many limitations, like being unable to identify causes of file changes or timings of changes. It also often requires correlation with other sources' findings to be useful in investigations.

## 4. Further Exploration
I would like to learn more about how hashing algorithms are invented/found and what exactly makes them so hard to reverse. I would also like to explore how systems are able to monitor file hashes in real time.

---
*This write-up documents my independent learning and investigation.
