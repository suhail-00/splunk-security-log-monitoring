# Presentation script (about 2 minutes)

Good morning everyone, I'm Mohammed Suhail, and my micro project is a security log monitoring platform built on Splunk.

The idea is simple. Every system keeps logs, and when someone attacks it, the proof is usually sitting in those logs. But there are so many lines that nobody can read them by hand. So I wanted to build something that reads them for me and tells me when something looks wrong.

First, I installed Splunk on my laptop and created one index for all my security data. Then I loaded two kinds of logs: the real Windows event logs from my own machine, and an SSH log with 313 events that I generated with a PowerShell script. It includes six attackers each trying 40 wrong passwords, one attacker who finally gets in, some normal logins, and a few sudo commands. I used simulated data because attacking a real server isn't safe, and this way I know exactly what the answer should be.

After that, I wrote eight searches in Splunk to look for attacks and mapped each one to a MITRE ATT&CK technique.

The most interesting search connects two events. It looks for an IP that failed many times and then logged in successfully. It found exactly one, 103.253.145.12, with 40 failures and then a successful login as admin. That is most likely a hacked account. Counting failed logins alone would have shown six attackers looking equally bad.

Then I set up three alerts, and all three triggered with Critical, High and Medium levels. Finally, I built a dashboard with 12 panels that shows everything in one place.

I should be honest about the limits. The SSH data is simulated, so this proves my searches work as designed, not that they would be perfectly accurate on real traffic. The alerts also only notify; they don't block anything yet.

For future work, I want to test it on real logs, add threat intelligence feeds, and connect a SOAR tool so the system can respond automatically.

Thank you, I'm happy to answer any questions.
