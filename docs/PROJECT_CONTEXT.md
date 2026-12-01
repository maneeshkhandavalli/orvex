# Orvex — Project Context

Orvex is an open-source, desktop-based endpoint security application designed to help users protect their computers from malware, malicious software, suspicious applications and unauthorized system activity.

The primary motivation behind Orvex comes from a real security incident where installing cracked software resulted in malware gaining administrator-level access to a Windows laptop. The malware subsequently compromised multiple online accounts, including Discord and Instagram.

The goal is to build a security application that helps prevent situations like this by continuously checking the system and identifying potentially dangerous software before it can cause damage.

## Core Concept

Orvex should act as a security companion that operates in the background, monitors the system and evaluates the safety of applications and processes.

It should not simply be another antivirus interface. The focus is on application trust, proactive threat detection, system monitoring and protecting users from potentially malicious software.

## Main Capabilities

**1. Startup Security Checks**
- Automatically perform security checks when the computer starts.
- Identify suspicious startup applications and processes.
- Detect potentially malicious scheduled tasks and services.
- Identify suspicious system modifications and persistence mechanisms.

**2. Downloaded Application Inspection**
- Detect newly downloaded applications.
- Inspect applications before their first execution wherever technically possible.
- Pay particular attention to unsigned, unverified and unknown-publisher applications.
- Evaluate digital signatures, file hashes, reputation and malware indicators.
- Warn users about suspicious applications.
- Provide options to block or quarantine potentially malicious files.

**3. Application Trust Analysis**
- Evaluate whether applications come from trusted publishers.
- Identify suspicious executables and scripts.
- Combine multiple security indicators instead of relying solely on digital signatures.
- Provide understandable risk assessments and explanations.

**4. Live System Monitoring**
- Monitor running processes and suspicious activity.
- Identify unexpected changes to startup configurations.
- Detect suspicious network connections.
- Identify potentially malicious persistence mechanisms.
- Alert users when unusual system activity is detected.

**5. Threat Response**
- Allow suspicious files to be quarantined.
- Provide options to terminate suspicious processes where appropriate.
- Give users clear information about detected threats.
- Maintain a history of detections and security events.

**6. Security History**
- Maintain a record of security scans.
- Show detected threats and suspicious applications.
- Record application inspection results.
- Provide a timeline of relevant security events.

## Technology and Platform Decisions

- Initial target platform: Windows 11.
- Primary programming language: Rust.
- Desktop application framework: Tauri.
- Frontend: React and TypeScript.
- Open-source project.
- Future platform support: Linux and potentially macOS.

Orvex should be designed with cross-platform compatibility in mind, even though the initial release will target Windows 11.

## Product Philosophy

- Lightweight and resource-efficient.
- Privacy-focused, with local processing wherever possible.
- Transparent about what is being scanned and why something is flagged.
- Minimal false positives.
- No unnecessary background resource consumption.
- Security decisions should be explainable to ordinary users.
- Avoid collecting or transmitting personal data unnecessarily.
- Never claim that an application or system is completely safe based on a single scan.

## Overall Vision

Orvex aims to give ordinary computer users greater visibility and control over their system's security.

The ultimate goal is to create a lightweight, trustworthy, open-source security application that proactively identifies threats rather than relying entirely on users discovering that their accounts or computers have already been compromised.
