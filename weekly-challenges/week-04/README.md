# Weekly Cybersecurity Challenge – Week 04

## 1. Challenge Overview
- Challenge name: Permissions and Least Privilege
- Date completed: 2/1/2027
- Cybersecurity domain: Operating System Security
- Platform: Windows
- Difficulty: Intermediate

### Objectives
- Understand users, groups and file ownership
- Interpret symbolic and octal Linux permissions
- Understand the principle of least privilege
- Identify excessive and insufficient permissions
- Investigate suspicious permission changes

## 2. Challenges

### 2.1 Permission analysis

Covered fundamental Operating System Security and permission concepts through a series of knowledge-check exercises.

**Topics included:**
- Symbolic and octal Linux permissions
- Permission precedence
- File and directory permissions
- Principle of least privilege

### 2.2 Hands-on operating system inspection

Executed a series of commands to investigate how file permissions are handled on Windows

![whoami](evidence/01-whoami.png)

First, I ran whoami to find the Windows security account under which my current PowerShell process is running.
![Create test](evidence/02-test-creation.png)

Then, I created a test file test.txt to conduct file permission tests on.

![Experiment 1](evidence/03-experiment-1.png)

The owner indicates the owner of the target file, AccessToString shows different permissions. NT AUTHORITY\SYSTEM, BUILTIN\Administrators and the owner have FullControl permissions

![Experiment 2](evidence/04-experiment-2.png)

Each group mentioned in this output has more details regarding their permissions. FileSystemRights show their permissions on the target file, being FullControl in this case. AccessControlType shows whether they are allowed this right or not, in this case they are. IdentityReference shows the user/group relevant to the entry. IsInherited shows whether the permission on the file was inherited from the parent directory, which was True in this case.

**Key Takeaway:**

File and filesystem privileges can easily be checked through the command line, in addition to the GUI, on various operating systems. Monitoring these privileges is important to ensure all users only have the minimum privilege necessary.

### 2.3 Python Linux file permission conversion
I wrote two simple Python functions to convert Linux permissions between their symbolic and octal representations.

![Symbolic to octal](evidence/05-symbolic-to-octal.png)

I wrote a function symbolic_to_octal(symbolic) that takes in a symbolic Linux permission and returns its octal representation.

![Octal to symbolic](evidence/06-octal-to-symbolic.png)

I wrote another function octal_to_symbolic(octal) that takes in an octal Linux permission and returns its symbolic representation.

**Key Takeaway:**

Linux file permissions can be represented in both symbolic and octal notation. It is important to know how to interpret both representations and convert between them as permissions from different sources may be represented differently

### 2.4 Python file permission auditing
I wrote a simple Python program to audit file permissions:

I was provided with information about a filesystem's users and permissions:

![Users](evidence/07-users.png)

The users dictionary maps every recognised user to the groups they belong to.

![Files](evidence/08-files.png)

The files list contains dictionaries which have various details regarding files within the filesystem.

![Policy](evidence/09-policy.png)

The policy dictionary maps files to approved permissions by user.

**Observations:**
- All permissions are stored in symbolic representation
- Files represents the actual permissions within the filesystem, while policy represents the expected permissions

**My Plan:**
- Track all findings in a nested dictionary
- Iterate through the files list
- Iterate through the policy dictionary
- Check for name matches, then group matches to decide which parts of the file permissions apply
- Compare actual and expected permissions and store deviations in the findings dictionary
- Any users not in the policy dictionary for a particular file should have no access

**Initial Solution:**

![Initial Solution 1](evidence/10-initial-solution-1.png)

I wrote a function audit(users, files, policy) that takes in the relevant information and iterates through files and file-specific policies. The function then uses string slicing to select the part of the file permission relevant for the current user. Finally, the function compares the actual and expected permissions and adds the finding to the dictionary.

![Initial Solution 2](evidence/11-initial-solution-2.png)

Then, I wrote another function generate_report(findings) which takes in the output from the first function and generates a report. The function also provides an aggregate summary after all the individual findings.

![Initial Result 1](evidence/12-initial-result-1.png)

Terminal output shows all the findings identified. As seen from the first few findings, the program successfully identifies deviations from the policy and indicates excessive or insufficient permissions for each finding.

![Initial Result 2](evidence/13-initial-result-2.png)

The aggregate summary shows that the program managed to identify 4 compliant permissions and 4 permissions that do not comply with the policy.

**Limitations:**

I found a few key limitations with my current implementation. Firstly, audit(users, files, policy) currently iterates through files, then iterates through file_policy, without ever iterating through users. This means that users not found in the policy will not get their permissions checked by the program. Secondly, the function currently checks for group membership using a list, which has an average time complexity of O(n).

**Revised Solution:**

I decided to modify both functions to solve some of the issues identified above.

![Revised Solution 1](evidence/14-revised-solution-1.png)

The audit(users, files, policy) function now iterates through users, then files, instead of iterating through files, then policy. This ensures that every user is checked. User groups are also now stored in a set rather than a list, so membership checks now have an average time complexity of O(1) compared to the previous O(n).

![Revised Solution 2](evidence/15-revised-solution-2.png)

The generate_report(findings) function has also received changes to accommodate the changes to the audit function.

**Remaining Limitations**

Despite the revisions, I still found a key limitation with the implementation.

![Limitation](evidence/16-limitation.png)

The audit(users, files, policy) function currently assumes that all users not found in file_policy belong to the 'others' category of the file permission. However, the user could also be part of a group which has different permissions.

**Final Solution:**

I further revised the audit function to address the limitation identified above.

![Final Solution](evidence/17-final-solution.png)

Instead of the additional branch in the first revision to check for whether the user is found in file_policy, the function ignores this check initially. Only after the relevant permission is found, the function does one check to see if the user is in file_policy. This sets the value for the expected permissions the user would have. Afterwards, the previous logic continues regardless of whether the user was found in file_policy. This not only solves the limitation identified earlier but makes the program simpler and easier to maintain as well.

![Final result 1](evidence/18-final-result-1.png)

As seen in the final output, the function is now able to audit permissions even if the user cannot be found in the policy dictionary. The function also does not assume the user is not in a relevant group when doing so.

![Final result 2](evidence/19-final-result-2.png)

As seen in the aggregate summary, the new program has also created more findings, showing that the improvements have helped ensure all permissions are properly audited.

**Key Takeaway:**

It is important to ensure that every user only has access to the minimum privileges necessary on any file, and it is also important to ensure that they have the privileges they need. Auditing programs are able to automate this checking, however they rely on the accuracy and reliability of the input values, which can be difficult to ensure.

### 2.5 Investigative Exercise
I analysed a timeline of events shown below:

![Timeline](evidence/20-timeline.png)

The permission audit findings are as follows:

![Findings](evidence/21-audit-findings.png)

**Analysis:**
- The permission change gave users within the group write access, and gave other users read access

**Hypothesis:**

The permission change may have allowed users within the group write access, so one of the users in the group may have modified policy.conf. However, the timeline does not establish that malicious activity occurred. It would make sense if policy.conf were modified in the middle of maintenance, but this isn't certain until more details are provided

**Possible actions to be taken:**

Check if maintenance was scheduled at this time and ask the administrator what was done during it or the reason for permission changes. Investigate what type of information or data is in policy.conf. It may also be useful to check logs to see if any logins happened in that time range and check for processes associated with policy.conf

**Possible application with week 3:**

I could eventually design a defensive security tool that would check through relevant file permissions every time a file is detected to be modified. If any user has excessive permissions to that file, the modification may be more suspicious. It would also be important to detect changes in file permissions on top of detecting changes in file content.

**Key Takeaway:**

Just because events happen at times when they would make sense does not prove that activity is legitimate. Permission auditing is important to ensure that users only have the minimum privilege necessary. However, it is usually insufficient on its own in determining whether activity is malicious. It can still be used to supplement other sources of information during investigations.

## 3. Lessons Learned and Key Takeaways
Throughout this challenge, I have learned how operating systems like Windows and Linux manage file permissions. I have learned how to interpret both symbolic and octal representations of Linux permissions as well. I have also learned how permission auditing works and how it may assist in ensuring least privilege and conducting investigations. However, permission auditing on its own is usually not enough to make a verdict during an investigation.

## 4. Further Exploration
I would like to learn more about how file permissions can be managed across larger filesystems and how least privilege can be ensured. I would also like to possibly experiment with incorporating permission auditing with other cybersecurity concepts to create a defensive security application in the future.

---
*This write-up documents my independent learning and investigation.
