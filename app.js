// BlueAudit Dashboard Application Logic

// Application State
const state = {
    os: 'windows', // 'windows' | 'macos'
    activeStep: 1,  // 1, 2, 3, 4
    selectedAuditId: 'password_strength',
    audits: {
        // Step 1
        password_strength: 'fail',
        mfa_status: 'fail',
        // Step 2
        os_updates: 'fail',
        shadow_apps: 'fail',
        // Step 3
        guest_account: 'fail',
        admin_rights: 'fail',
        // Step 4
        firewall_active: 'fail',
        disk_encryption: 'fail'
    },
    cvssSliders: {
        av: 3, // Attack Vector (0: Physical, 1: Local, 2: Adjacent, 3: Network)
        ui: 2, // User Interaction (0: Required, 1: Passive, 2: None)
        e: 2,  // Exploit Maturity (0: Unproven, 1: PoC, 2: Active/Attacked)
        cr: 2  // Confidentiality Requirement (0: Low, 1: Medium, 2: High)
    }
};

// Command Toolkit Mapping Matrix
const commandMatrix = {
    windows: {
        password_strength: {
            name: "Audit Local Password Policy",
            tool: "net accounts",
            cmd: "net accounts",
            simulation: `Force local password policies to match modern complexity...
Checking password policy limits:
Minimum password length: 8
Password uniqueness: 5
Maximum password age: 42 days (Legacy periodic expiry active!)
WARNING: Legacy periodic expiration forced. Shift to NIST 800-63B.`,
            parseRegex: /(MinPasswordLength|minimum password length)/i,
            passOutput: `Minimum password length: 14\nPassword history: 0\nMaximum password age: Unlimited (NIST Standard: memory length, no forced expiry)`
        },
        mfa_status: {
            name: "Verify Windows Hello / FIDO Key Login",
            tool: "Get-CimInstance",
            cmd: "Get-CimInstance -Namespace root/Microsoft/Windows/IdentityStore -ClassName MSFT_IdentityUserKey",
            simulation: `Inspecting hardware-backed FIDO2 authenticators...
Checking biometric Hello and PIN configs:
Biometrics: Inactive
FIDO2 USB Keys: None registered
ERROR: Standard passwords only. MFA is absent or uses vulnerable SMS protocols.`,
            parseRegex: /(WebAuthn|FIDO2|MSFT_IdentityUserKey|TPM)/i,
            passOutput: `IdentityKeys found: FIDO2-Yubikey-01 (TPM Protected)\nPasskey Authentication: ENABLED`
        },
        os_updates: {
            name: "Query Pending Security Updates",
            tool: "Get-WUList (PSWindowsUpdate)",
            cmd: "Get-WUList",
            simulation: `Checking Windows Update status...
Pending updates: 4 Security Patches, 2 Driver Updates
Last check date: 14 days ago
VULNERABLE: Systems updates are decaying. Patch KB5034123 missing.`,
            parseRegex: /(0 Updates|Up-to-date|No pending updates)/i,
            passOutput: `Computer is up to date.\nPending updates: 0`
        },
        shadow_apps: {
            name: "Inventory Local Applications",
            tool: "Get-ItemProperty (Uninstall Registry)",
            cmd: "Get-ItemProperty HKLM:\\Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* | Select-Object DisplayName",
            simulation: `Listing installed applications...
Found: Spotify (intern-session)
Found: µTorrent (Warning: Shadow IT)
Found: VLC Player
WARNING: Unapproved software (uTorrent) running in local user space.`,
            parseRegex: /(Audited|Approved Only|0 Shadow Apps)/i,
            passOutput: `Audit Complete: All software matches corporate baseline.\nApproved applications verified: 12`
        },
        guest_account: {
            name: "Audit Local Guest Accounts",
            tool: "Get-LocalUser",
            cmd: "Get-LocalUser -Name 'Guest' | Select-Object Name, Enabled",
            simulation: `Checking Guest account status...
Name    Enabled
----    -------
Guest   True
CRITICAL: Guest account is ENABLED. Potential entry point for attackers.`,
            parseRegex: /Guest\s+False/i,
            passOutput: `Name    Enabled\n----    -------\nGuest   False`
        },
        admin_rights: {
            name: "List Administrators Group",
            tool: "Get-LocalGroupMember",
            cmd: "Get-LocalGroupMember -Group 'Administrators' | Select-Object Name, PrincipalSource",
            simulation: `Querying local administrators...
Name                     PrincipalSource
----                     ---------------
DESKTOP-8A7B\\Administrator Local
DESKTOP-8A7B\\User          Local (Over-privileged)
DESKTOP-8A7B\\GuestAdmin    Local (Orphaned Account)
WARNING: Privilege Creep detected. Multiple local accounts have admin status.`,
            parseRegex: /(DESKTOP-8A7B\\Administrator\s+Local$)/m, // Or simplified check
            passOutput: `Name                     PrincipalSource\n----                     ---------------\nDESKTOP-8A7B\\Administrator Local\nDESKTOP-8A7B\\DomainAdmin  Domain`
        },
        firewall_active: {
            name: "Verify Active Firewall Profiles",
            tool: "Get-NetFirewallProfile",
            cmd: "Get-NetFirewallProfile -Profile Domain,Public,Private | Select-Object Name, Enabled",
            simulation: `Querying local firewall profiles...
Name    Enabled
----    -------
Domain  False
Private False
Public  False
CRITICAL: Firewall is DISABLED on all network profiles.`,
            parseRegex: /Enabled\s+True|Enabled\s+:\s+True/i,
            passOutput: `Name    Enabled\n----    -------\nDomain  True\nPrivate True\nPublic  True`
        },
        disk_encryption: {
            name: "Check BitLocker Encryption Status",
            tool: "Get-BitLockerVolume",
            cmd: "Get-BitLockerVolume -MountPoint C: | Select-Object VolumeStatus, ProtectionStatus",
            simulation: `Querying drive C: encryption properties...
VolumeStatus : FullyDecrypted
ProtectionStatus : Off
CRITICAL: Full Disk Encryption is disabled. Local data can be read from disk.`,
            parseRegex: /(FullyEncrypted|Protection\s+On|ProtectionStatus\s+:\s+On)/i,
            passOutput: `VolumeStatus : FullyEncrypted\nProtectionStatus : On`
        }
    },
    macos: {
        password_strength: {
            name: "Check macOS Password Policies",
            tool: "pwpolicy",
            cmd: "pwpolicy -getaccountpolicies",
            simulation: `Reading local account policy parameters...
Policy: minLength=4 (Legacy setup)
Max password life: 90 days (Legacy expiry active)
WARNING: Outdated password policies loaded. Adjust to NIST guidelines.`,
            parseRegex: /(minLength=14|no forced expiry|NIST)/i,
            passOutput: `Policies verified: minLength=14, history=0, expiry=none (NIST Compliant)`
        },
        mfa_status: {
            name: "Check SmartCard and Passkey setup",
            tool: "security (Keychains)",
            cmd: "security list-smartcards",
            simulation: `Checking connected smartcards and secure keys...
Smartcards: None detected
Passkey Keychain: Inactive or local-only
WARNING: Phishing-resistant authenticators missing.`,
            parseRegex: /(SmartCard|FIDO2|Passkey|SecureEnclave)/i,
            passOutput: `SmartCard: FIDO2 Token Enabled\nSecure Enclave: FaceID/TouchID Active`
        },
        os_updates: {
            name: "Query macOS System Updates",
            tool: "softwareupdate",
            cmd: "softwareupdate -l",
            simulation: `Finding available software updates...
Software Update Tool
Finding available software:
* macOS Sequoia 15.1 Update-15.1
    Size: 2.1 GB, [Recommended]
WARNING: macOS update is decaying. Unpatched security flaws exist.`,
            parseRegex: /(No new software available|up to date)/i,
            passOutput: `Software Update Tool\nNo new software available.\nSystem is up to date.`
        },
        shadow_apps: {
            name: "Scan Application Directory",
            tool: "ls /Applications",
            cmd: "ls /Applications",
            simulation: `Listing Application directory contents...
Applications:
- Spotify.app (Intern)
- Transmission.app (Warning: Shadow BitTorrent app)
- Zoom.app
WARNING: Shadow application (Transmission) detected in folder.`,
            parseRegex: /(Audited|Approved Only|0 Shadow Apps)/i,
            passOutput: `Audit Complete: All apps are verified as compliant with core policies.`
        },
        guest_account: {
            name: "Audit macOS Guest Accounts",
            tool: "sysadminctl",
            cmd: "sysadminctl -guestAccount status",
            simulation: `Checking Guest account permission...
sysadminctl: Guest account is enabled.
CRITICAL: Guest account active. Risk of local perimeter bypass.`,
            parseRegex: /(guest account is disabled|disabled)/i,
            passOutput: `sysadminctl: Guest account is disabled.`
        },
        admin_rights: {
            name: "Audit Admin Group Members",
            tool: "dscl (Directory Service CLI)",
            cmd: "dscl . -read /Groups/admin GroupMembership",
            simulation: `Querying system admin group memberships...
GroupMembership: root dhruv guestuser (Warning: excess member!)
WARNING: Guest accounts or non-sysadmins have administrative rights.`,
            parseRegex: /(GroupMembership:\s+root\s+dhruv$|GroupMembership:\s+root$)/i,
            passOutput: `GroupMembership: root dhruv`
        },
        firewall_active: {
            name: "Verify Application Firewall (ALF)",
            tool: "socketfilterfw",
            cmd: "defaults read /Library/Preferences/com.apple.alf globalstate",
            simulation: `Querying ALF plist file status...
globalstate: 0 (Firewall Disabled)
CRITICAL: System Application Firewall is inactive. Inbound traffic allowed.`,
            parseRegex: /(globalstate:\s+1|state:\s+1|socketfilterfw\s+is\s+enabled|enabled)/i,
            passOutput: `globalstate: 1\nmacOS Application Firewall is enabled (Stealth Mode).`
        },
        disk_encryption: {
            name: "Verify FileVault Status",
            tool: "fdesetup",
            cmd: "fdesetup status",
            simulation: `Querying FileVault disk utility...
FileVault is Off.
CRITICAL: Drive storage is decrypted. Risk of data exposure on theft.`,
            parseRegex: /FileVault\s+is\s+On/i,
            passOutput: `FileVault is On.`
        }
    }
};

// Elements Cache
const elements = {
    btnWin: document.getElementById('btn-win'),
    btnMac: document.getElementById('btn-mac'),
    timeWidget: document.getElementById('time-widget'),
    termLogs: document.getElementById('term-logs'),
    btnSimulateShell: document.getElementById('btn-simulate-shell'),
    btnOpenPasteModal: document.getElementById('btn-open-paste-modal'),
    btnClearTerm: document.getElementById('btn-clear-term'),
    currentCmdType: document.getElementById('current-cmd-type'),
    matrixCheckName: document.getElementById('matrix-check-name'),
    matrixToolName: document.getElementById('matrix-tool-name'),
    cmdDisplayText: document.getElementById('cmd-display-text'),
    btnCopyCmd: document.getElementById('btn-copy-cmd'),
    
    // Checklist Progress
    checklistProgressBar: document.getElementById('checklist-progress-bar'),
    checklistProgressText: document.getElementById('checklist-progress-text'),
    
    // CVSS Elements
    cvssScoreValue: document.getElementById('cvss-score-value'),
    cvssSeverityLabel: document.getElementById('cvss-severity-label'),
    
    sliderAV: document.getElementById('slider-av'),
    sliderUI: document.getElementById('slider-ui'),
    sliderE: document.getElementById('slider-e'),
    sliderCR: document.getElementById('slider-cr'),
    
    valAV: document.getElementById('val-av'),
    valUI: document.getElementById('val-ui'),
    valE: document.getElementById('val-e'),
    valCR: document.getElementById('val-cr'),
    
    // Funnel Tiers
    tierCritical: document.getElementById('tier-critical'),
    tierHigh: document.getElementById('tier-high'),
    tierMedium: document.getElementById('tier-medium'),
    tierLow: document.getElementById('tier-low'),
    
    critDetail: document.getElementById('crit-detail'),
    highDetail: document.getElementById('high-detail'),
    medDetail: document.getElementById('med-detail'),
    lowDetail: document.getElementById('low-detail'),

    // Report
    repValOS: document.getElementById('rep-val-os'),
    repValDate: document.getElementById('rep-val-date'),
    repValScore: document.getElementById('rep-val-score'),
    repValSeverity: document.getElementById('rep-val-severity'),
    repListFlaws: document.getElementById('rep-list-flaws'),
    repListRemediations: document.getElementById('rep-list-remediations'),
    repBoxVerification: document.getElementById('rep-box-verification'),
    repStatusBadge: document.getElementById('rep-status-badge'),
    
    // Standards Mapping
    isoPct: document.getElementById('iso-pct'),
    socPct: document.getElementById('soc-pct'),
    cisPct: document.getElementById('cis-pct'),
    chipIso: document.getElementById('chip-iso'),
    chipSoc: document.getElementById('chip-soc'),
    chipCis: document.getElementById('chip-cis'),

    // Actions
    btnExportMd: document.getElementById('btn-export-md'),
    btnExportJson: document.getElementById('btn-export-json'),
    btnPrintReport: document.getElementById('btn-print-report'),
    
    // Modal
    pasteModal: document.getElementById('paste-modal'),
    btnCloseModal: document.getElementById('btn-close-modal'),
    btnCancelModal: document.getElementById('btn-cancel-modal'),
    btnParseModal: document.getElementById('btn-parse-modal'),
    modalPasteArea: document.getElementById('modal-paste-area'),
    modalParserHint: document.getElementById('modal-parser-hint'),
    statusTerminal: document.getElementById('status-terminal')
};

// Initial setup
function init() {
    updateTime();
    setInterval(updateTime, 1000);
    
    // Set default audit date to current
    const today = new Date().toISOString().split('T')[0];
    elements.repValDate.textContent = today;
    
    setupEventListeners();
    selectAuditItem('password_strength');
    updateUI();
    
    // Simple system connection simulation
    setTimeout(() => {
        elements.statusTerminal.textContent = "[AUTH] Connection Established. Awaiting system logs...";
    }, 2000);
}

// Time Widget
function updateTime() {
    const now = new Date();
    const hrs = String(now.getHours()).padStart(2, '0');
    const mins = String(now.getMinutes()).padStart(2, '0');
    const secs = String(now.getSeconds()).padStart(2, '0');
    elements.timeWidget.textContent = `${hrs}:${mins}:${secs}`;
}

// Event Listeners
function setupEventListeners() {
    // OS Toggle Buttons
    elements.btnWin.addEventListener('click', () => setOS('windows'));
    elements.btnMac.addEventListener('click', () => setOS('macos'));
    
    // Tab Button Handlers
    document.querySelectorAll('.tab-btn').forEach(btn => {
        btn.addEventListener('click', (e) => {
            const step = parseInt(btn.dataset.step);
            setActiveStep(step);
        });
    });
    
    // Checklist Card Click & Toggle Option Handlers
    document.querySelectorAll('.audit-card').forEach(card => {
        card.addEventListener('click', (e) => {
            // If user clicked inside a toggle option, let that handler process it
            if (e.target.classList.contains('toggle-option')) return;
            
            const auditId = card.dataset.auditId;
            selectAuditItem(auditId);
        });
    });
    
    // Toggle options handlers
    document.querySelectorAll('.toggle-option').forEach(btn => {
        btn.addEventListener('click', (e) => {
            const auditCard = btn.closest('.audit-card');
            const auditId = auditCard.dataset.auditId;
            const newStatus = btn.dataset.status;
            
            setAuditStatus(auditId, newStatus);
            updateUI();
        });
    });

    // Console Action Handlers
    elements.btnSimulateShell.addEventListener('click', runMockSimulation);
    elements.btnOpenPasteModal.addEventListener('click', openPasteModal);
    elements.btnClearTerm.addEventListener('click', () => {
        elements.termLogs.innerHTML = `<div class="term-line system">[SYS] Console cleared. Ready for next verification run.</div>`;
    });
    
    elements.btnCopyCmd.addEventListener('click', copyCommandToClipboard);
    
    // Modal controls
    elements.btnCloseModal.addEventListener('click', closePasteModal);
    elements.btnCancelModal.addEventListener('click', closePasteModal);
    elements.btnParseModal.addEventListener('click', handleLogParse);

    // CVSS Slider Handlers
    elements.sliderAV.addEventListener('input', (e) => {
        state.cvssSliders.av = parseInt(e.target.value);
        updateUI();
    });
    elements.sliderUI.addEventListener('input', (e) => {
        state.cvssSliders.ui = parseInt(e.target.value);
        updateUI();
    });
    elements.sliderE.addEventListener('input', (e) => {
        state.cvssSliders.e = parseInt(e.target.value);
        updateUI();
    });
    elements.sliderCR.addEventListener('input', (e) => {
        state.cvssSliders.cr = parseInt(e.target.value);
        updateUI();
    });

    // Action Handlers
    elements.btnExportMd.addEventListener('click', exportMarkdownReport);
    elements.btnExportJson.addEventListener('click', exportJsonReport);
    elements.btnPrintReport.addEventListener('click', () => window.print());
}

// OS Config
function setOS(os) {
    state.os = os;
    elements.btnWin.classList.toggle('active', os === 'windows');
    elements.btnMac.classList.toggle('active', os === 'macos');
    
    // Update terminal label
    elements.currentCmdType.textContent = os === 'windows' ? 'WINDOWS POWERSHELL' : 'MACOS TERMINAL (ZSH)';
    
    // Refresh command matrix and console details
    selectAuditItem(state.selectedAuditId);
    
    // Update UI elements
    updateUI();
    
    addConsoleLine(`Target OS changed to: ${os.toUpperCase()}`, 'system');
}

// Active step tabs handler
function setActiveStep(step) {
    state.activeStep = step;
    
    // Update tab header buttons
    document.querySelectorAll('.tab-btn').forEach(btn => {
        btn.classList.toggle('active', parseInt(btn.dataset.step) === step);
    });
    
    // Update tab content displays
    document.querySelectorAll('.tab-pane').forEach((pane, idx) => {
        pane.classList.toggle('active', (idx + 1) === step);
    });
    
    // Automatically select the first audit of the newly focused step
    let targetAudit = 'password_strength';
    if (step === 2) targetAudit = 'os_updates';
    else if (step === 3) targetAudit = 'guest_account';
    else if (step === 4) targetAudit = 'firewall_active';
    
    selectAuditItem(targetAudit);
}

// Click and load audit matrix
function selectAuditItem(auditId) {
    state.selectedAuditId = auditId;
    
    // Highlight UI card
    document.querySelectorAll('.audit-card').forEach(card => {
        card.classList.toggle('selected', card.dataset.auditId === auditId);
    });
    
    // Retrieve command config based on current OS and target audit ID
    const cmdDetails = commandMatrix[state.os][auditId];
    if (cmdDetails) {
        elements.matrixCheckName.textContent = cmdDetails.name;
        elements.matrixToolName.textContent = cmdDetails.tool;
        elements.cmdDisplayText.textContent = cmdDetails.cmd;
    }
}

// Update state value for audit item
function setAuditStatus(auditId, status) {
    state.audits[auditId] = status;
    
    // Sync UI card toggles classes
    const card = document.querySelector(`.audit-card[data-audit-id="${auditId}"]`);
    if (card) {
        card.classList.toggle('state-fail', status === 'fail');
        card.classList.toggle('state-pass', status === 'pass');
        
        // Find toggles inside card and activate correct option
        card.querySelectorAll('.toggle-option').forEach(opt => {
            opt.classList.toggle('active', opt.dataset.status === status);
        });
    }
}

// Dynamic state rendering UI coordinator
function updateUI() {
    // 1. Calculate Audit Checklist Progress
    let passedCount = 0;
    const totalCount = Object.keys(state.audits).length;
    
    Object.keys(state.audits).forEach(id => {
        const status = state.audits[id];
        setAuditStatus(id, status); // sync card styles
        if (status === 'pass') passedCount++;
    });
    
    const pct = Math.round((passedCount / totalCount) * 100);
    elements.checklistProgressBar.style.width = `${pct}%`;
    elements.checklistProgressText.textContent = `${passedCount}/${totalCount} Audits Passed`;
    
    // Sync flow step highlights
    document.getElementById('flow-step-input').classList.toggle('active', passedCount === 0);
    document.getElementById('flow-step-process').classList.toggle('active', passedCount > 0 && passedCount < totalCount);
    document.getElementById('flow-step-output').classList.toggle('active', passedCount === totalCount);

    // 2. Adjust slider text labels values
    const avLabels = ['Physical (0.2)', 'Local (0.4)', 'Adjacent (0.6)', 'Network (0.85)'];
    const uiLabels = ['Required (0.5)', 'Passive (0.7)', 'None (0.85)'];
    const eLabels = ['Unproven (0.2)', 'PoC (0.7)', 'Active/Attacked (1.0)'];
    const crLabels = ['Low (0.3)', 'Medium (0.7)', 'High (1.0)'];
    
    elements.valAV.textContent = avLabels[state.cvssSliders.av];
    elements.valUI.textContent = uiLabels[state.cvssSliders.ui];
    elements.valE.textContent = eLabels[state.cvssSliders.e];
    elements.valCR.textContent = crLabels[state.cvssSliders.cr];
    
    // 3. Dynamic CVSS 4.0 Calculation Logic
    // CVSS Score connects with audit checklist. Each failed item increases severity factors
    let cvssMultiplier = 1.0;
    let baseScore = 0.0;
    
    // Weights calculations
    const avWeights = [2.0, 4.5, 6.5, 8.5];
    const uiWeights = [4.0, 7.0, 9.0];
    const eWeights = [0.4, 0.7, 1.0];
    const crWeights = [0.4, 0.7, 1.0];
    
    const wAV = avWeights[state.cvssSliders.av];
    const wUI = uiWeights[state.cvssSliders.ui];
    const wE = eWeights[state.cvssSliders.e];
    const wCR = crWeights[state.cvssSliders.cr];
    
    // Calculate raw CVSS
    baseScore = ((wAV * 0.5) + (wUI * 0.3) + 3.0) * wE * wCR;
    
    // Modify base score based on audit failures
    const failedItemsCount = totalCount - passedCount;
    if (failedItemsCount > 0) {
        // Boost score based on number of active vulnerabilities
        baseScore = baseScore + (failedItemsCount * 0.4);
    } else {
        // Zero vulnerabilities = security is optimized
        baseScore = 0.0;
    }
    
    // Constrain score between 0.0 and 10.0
    const cvssScore = Math.min(10.0, Math.max(0.0, parseFloat(baseScore.toFixed(1))));
    
    // Update score text in UI
    elements.cvssScoreValue.textContent = cvssScore.toFixed(1);
    
    let severityLabel = 'LOW';
    if (cvssScore === 0.0) severityLabel = 'NONE';
    else if (cvssScore >= 9.0) severityLabel = 'CRITICAL';
    else if (cvssScore >= 7.0) severityLabel = 'HIGH';
    else if (cvssScore >= 4.0) severityLabel = 'MEDIUM';
    
    elements.cvssSeverityLabel.textContent = severityLabel;
    elements.cvssSeverityLabel.className = 'score-label ' + severityLabel.toLowerCase();
    
    // Highlight correct tier in CVSS Funnel
    elements.tierCritical.classList.toggle('highlight', severityLabel === 'CRITICAL');
    elements.tierHigh.classList.toggle('highlight', severityLabel === 'HIGH');
    elements.tierMedium.classList.toggle('highlight', severityLabel === 'MEDIUM');
    elements.tierLow.classList.toggle('highlight', severityLabel === 'LOW' || severityLabel === 'NONE');

    // 4. Update Standards Alignment Mapping Percentages
    // ISO 27001 (4 checks): Passwords, Updates, Firewall, Disk Encryption
    const isoPassed = (state.audits.password_strength === 'pass' ? 1 : 0) +
                      (state.audits.os_updates === 'pass' ? 1 : 0) +
                      (state.audits.firewall_active === 'pass' ? 1 : 0) +
                      (state.audits.disk_encryption === 'pass' ? 1 : 0);
    const isoPctVal = Math.round((isoPassed / 4) * 100);
    elements.isoPct.textContent = `${isoPctVal}%`;
    elements.chipIso.classList.toggle('compliant', isoPctVal === 100);
    
    // SOC 2 (6 checks): Passwords, MFA, Guest Account, Admin Rights, Firewall, Disk Encryption
    const socPassed = (state.audits.password_strength === 'pass' ? 1 : 0) +
                      (state.audits.mfa_status === 'pass' ? 1 : 0) +
                      (state.audits.guest_account === 'pass' ? 1 : 0) +
                      (state.audits.admin_rights === 'pass' ? 1 : 0) +
                      (state.audits.firewall_active === 'pass' ? 1 : 0) +
                      (state.audits.disk_encryption === 'pass' ? 1 : 0);
    const socPctVal = Math.round((socPassed / 6) * 100);
    elements.socPct.textContent = `${socPctVal}%`;
    elements.chipSoc.classList.toggle('compliant', socPctVal === 100);
    
    // CIS Controls (3 checks): Shadow IT apps, Admin Rights, Guest accounts
    const cisPassed = (state.audits.shadow_apps === 'pass' ? 1 : 0) +
                      (state.audits.admin_rights === 'pass' ? 1 : 0) +
                      (state.audits.guest_account === 'pass' ? 1 : 0);
    const cisPctVal = Math.round((cisPassed / 3) * 100);
    elements.cisPct.textContent = `${cisPctVal}%`;
    elements.chipCis.classList.toggle('compliant', cisPctVal === 100);

    // 5. Generate Dynamic 1-Page Report Preview
    elements.repValOS.textContent = state.os === 'windows' ? 'Windows 11 (Secure Build)' : 'macOS Sequoia (Enforced)';
    elements.repValScore.textContent = `${passedCount} / ${totalCount} Passed`;
    elements.repValSeverity.textContent = severityLabel;
    
    // Dynamic lists items mappings
    const findingsDescriptions = {
        password_strength: { name: 'Weak Local Password Policy', remediate: 'Configure minimum password length to 14 characters and disable periodic forced expiration policy unless compromise is suspected (per NIST 800-63B guidelines).' },
        mfa_status: { name: 'Missing Multi-Factor Authentication', remediate: 'Enforce phishing-resistant multi-factor authentication (FIDO2 Keys / Passkeys) for all local session lock privileges.' },
        os_updates: { name: 'OS Software Updates Decaying', remediate: 'Enable OS Automatic Updates policy and download all outstanding security patches.' },
        shadow_apps: { name: 'Shadow Application Detected', remediate: 'Audit installed application registries, remove unapproved applications (e.g. peer-to-peer download clients), and enforce app baselines.' },
        guest_account: { name: 'Guest/Unauthenticated Account Enabled', remediate: 'Disable guest account logins across all terminal perimeters to block escalation gateways.' },
        admin_rights: { name: 'Privilege Creep: Local Admin Excesses', remediate: 'Perform auditing on local group memberships. Remove excess user accounts from the administrators group (Enforce Least Privilege).' },
        firewall_active: { name: 'Application Firewall Disabled', remediate: 'Enable the built-in system firewall (ALF on macOS / NetFirewallProfile on Windows) and set stealth filtering modes.' },
        disk_encryption: { name: 'Decrypted Physical Storage Volumes', remediate: 'Activate full disk encryption controls (BitLocker / FileVault) with secure boot/TPM key validation keys.' }
    };
    
    // Build Section 1 (Diagnosis) & Section 2 (Treatment)
    elements.repListFlaws.innerHTML = '';
    elements.repListRemediations.innerHTML = '';
    
    let activeFailures = false;
    
    Object.keys(state.audits).forEach(id => {
        if (state.audits[id] === 'fail') {
            activeFailures = true;
            const item = findingsDescriptions[id];
            
            // Diagnosis Item
            const flawLi = document.createElement('li');
            flawLi.className = 'fail-item';
            flawLi.innerHTML = `<span class="finding-title">⚠️ ${item.name}</span><span class="finding-desc">Audit status: Legacy/Unsecured settings. System fails security benchmark standards.</span>`;
            elements.repListFlaws.appendChild(flawLi);
            
            // Treatment Item
            const remLi = document.createElement('li');
            remLi.className = 'fail-item';
            remLi.innerHTML = `<span class="finding-title">🔧 Fix: ${item.name}</span><span class="finding-desc">${item.remediate}</span>`;
            elements.repListRemediations.appendChild(remLi);
        } else {
            // Compliant items
            const item = findingsDescriptions[id];
            
            const flawLi = document.createElement('li');
            flawLi.className = 'pass-item';
            flawLi.innerHTML = `<span class="finding-title">✓ Verified: ${item.name}</span><span class="finding-desc">System configured to modern security baseline standards.</span>`;
            elements.repListFlaws.appendChild(flawLi);
        }
    });
    
    if (!activeFailures) {
        elements.repListRemediations.innerHTML = `<li class="pass-item"><span class="finding-title">🛡️ System Fortified</span><span class="finding-desc">No remediation actions needed. All perimeters verified compliant with standards.</span></li>`;
        elements.repStatusBadge.textContent = 'SECURED // COMPLIANT';
        elements.repStatusBadge.className = 'value secure';
    } else {
        elements.repStatusBadge.textContent = 'UNSECURED // FAIL';
        elements.repStatusBadge.className = 'value';
    }
    
    // Build Section 3 (Verification Logs)
    let logsHtml = '';
    Object.keys(state.audits).forEach(id => {
        const cmdDetails = commandMatrix[state.os][id];
        const status = state.audits[id];
        const indicator = status === 'pass' ? '[OK] ' : '[FAIL]';
        const color = status === 'pass' ? '#39ff14' : '#ff3838';
        
        logsHtml += `<span style="color: ${color}">${indicator}</span> ${cmdDetails.cmd}\n`;
        if (status === 'pass') {
            logsHtml += `       --> Output: Verified active. Verified baseline config.\n`;
        } else {
            logsHtml += `       --> Output: Verification failed. Out of compliance.\n`;
        }
    });
    elements.repBoxVerification.innerHTML = logsHtml;
}

// Copy Console command string
function copyCommandToClipboard() {
    const textToCopy = elements.cmdDisplayText.textContent;
    navigator.clipboard.writeText(textToCopy)
        .then(() => {
            addConsoleLine(`Command copied to clipboard!`, 'system');
        })
        .catch(err => {
            console.error('Could not copy text: ', err);
        });
}

// Add line to CLI terminal
function addConsoleLine(text, type = 'output') {
    const line = document.createElement('div');
    line.className = `term-line ${type}`;
    line.textContent = text;
    elements.termLogs.appendChild(line);
    elements.termLogs.scrollTop = elements.termLogs.scrollHeight;
}

// Run interactive mock terminal verification typing
function runMockSimulation() {
    const auditId = state.selectedAuditId;
    const cmdDetails = commandMatrix[state.os][auditId];
    
    if (!cmdDetails) return;
    
    // Clear terminal line and start mock flow
    elements.termLogs.innerHTML = '';
    addConsoleLine(`[INIT] Running local verification check...`, 'system');
    
    setTimeout(() => {
        addConsoleLine(`$ ${cmdDetails.cmd}`, 'cmd');
    }, 400);
    
    setTimeout(() => {
        addConsoleLine(cmdDetails.simulation, 'output');
    }, 1200);
    
    setTimeout(() => {
        // Toggle options alert after execution simulation
        addConsoleLine(`[RESULT] Verification completed with warnings. Secure configurations required.`, 'error');
        addConsoleLine(`[ACTION] Prompt: Would you like to mock-apply the remediation fix now? [Y/N]`, 'system');
        
        // Auto-fix after simulation delay for ease of testing
        setTimeout(() => {
            addConsoleLine(`Remediation commands injected successfully.`, 'system');
            addConsoleLine(cmdDetails.passOutput, 'output');
            addConsoleLine(`[OK] Verification state: PASSED`, 'success');
            
            // Set status to pass
            setAuditStatus(auditId, 'pass');
            updateUI();
        }, 1200);
        
    }, 2200);
}

// Modal handling
function openPasteModal() {
    elements.modalPasteArea.value = '';
    const cmdDetails = commandMatrix[state.os][state.selectedAuditId];
    
    // Parser instructions hints
    elements.modalParserHint.innerHTML = `<strong>Expect Parser Flags:</strong><br>` +
        `OS: ${state.os.toUpperCase()} | Feature: ${cmdDetails.name}<br>` +
        `Paste command logs containing keyword terms. Examples:<br>` +
        `- Windows Firewall: <code>Enabled : True</code> | macOS ALF: <code>globalstate: 1</code><br>` +
        `- Windows Encryption: <code>FullyEncrypted</code> | macOS FileVault: <code>FileVault is On</code>`;
        
    elements.pasteModal.classList.add('active');
}

function closePasteModal() {
    elements.pasteModal.classList.remove('active');
}

// Handle Paste Verification logic (Dynamic logs parsing)
function handleLogParse() {
    const text = elements.modalPasteArea.value;
    const auditId = state.selectedAuditId;
    const cmdDetails = commandMatrix[state.os][auditId];
    
    if (!text.trim()) {
        alert('Please paste some terminal output before parsing.');
        return;
    }
    
    closePasteModal();
    elements.termLogs.innerHTML = '';
    addConsoleLine(`[PARSER] Scanning console input text against compliance dictionary...`, 'system');
    
    setTimeout(() => {
        const regex = cmdDetails.parseRegex;
        const matches = regex.test(text);
        
        if (matches) {
            addConsoleLine(`[OK] Regex match found! Verification flag detected in logs.`, 'success');
            addConsoleLine(`Parsed output matches baseline rules.`, 'output');
            
            setAuditStatus(auditId, 'pass');
            updateUI();
        } else {
            addConsoleLine(`[FAIL] Log inspection complete: No matching compliance flags found.`, 'error');
            addConsoleLine(`Please check that you copied the correct tool output.`, 'system');
        }
    }, 1000);
}

// Export Vulnerability Report to Markdown file download
function exportMarkdownReport() {
    const today = new Date().toISOString().split('T')[0];
    const passedCount = Object.values(state.audits).filter(v => v === 'pass').length;
    const totalCount = Object.keys(state.audits).length;
    
    let md = `# SYSTEM VULNERABILITY REPORT\n`;
    md += `DECODELABS CYBER SECURITY TRACK // GATEKEEPER COMPLIANCE\n\n`;
    md += `## Report Metadata\n`;
    md += `- **Audit Target OS:** ${state.os === 'windows' ? 'Windows' : 'macOS'}\n`;
    md += `- **Assessment Date:** ${today}\n`;
    md += `- **Compliance Level:** ${passedCount} / ${totalCount} Passed\n`;
    md += `- **Maximum Risk Rating:** ${elements.cvssSeverityLabel.textContent} (CVSS score: ${elements.cvssScoreValue.textContent})\n\n`;
    
    md += `---\n\n`;
    md += `## Section 1: Flaws Found (The Diagnosis)\n`;
    
    let activeFailures = false;
    Object.keys(state.audits).forEach(id => {
        if (state.audits[id] === 'fail') {
            activeFailures = true;
            md += `### [⚠️ UNSECURED] ${id.replace('_', ' ').toUpperCase()}\n`;
            md += `- **Vulnerability:** Legacy system settings bypass secure benchmarks.\n`;
            md += `- **Details:** Review the Execution Matrix to verify config via local tools.\n\n`;
        }
    });
    
    if (!activeFailures) {
        md += `✓ **All Audits Passed.** No system vulnerabilities detected.\n\n`;
    }
    
    md += `## Section 2: Remediation Actions (The Treatment)\n`;
    Object.keys(state.audits).forEach(id => {
        if (state.audits[id] === 'fail') {
            const matrix = commandMatrix[state.os][id];
            md += `### [FIX] Harken Perimeter ${id.replace('_', ' ').toUpperCase()}\n`;
            md += `- **Remediation Script:** Use \`${matrix.cmd}\` to inspect status.\n`;
            md += `- **Action Item:** Align configurations with NIST 800-63B standards and enable protections.\n\n`;
        }
    });
    
    if (!activeFailures) {
        md += `✓ **System Fortified.** No remediation actions required.\n\n`;
    }
    
    md += `## Section 3: Hardened Verification (The Proof)\n`;
    md += `\`\`\`bash\n`;
    md += elements.repBoxVerification.textContent;
    md += `\`\`\`\n\n`;
    
    md += `---\n`;
    md += `**Auditor Signature:** Blue Team Auditor\n`;
    md += `**Status:** ${activeFailures ? 'FAIL // OUT OF COMPLIANCE' : 'SECURED // SYSTEM FORTIFIED'}\n`;
    
    triggerFileDownload(md, `Vulnerability_Report_${today}.md`, 'text/markdown');
}

// Export Vulnerability Report to JSON file download
function exportJsonReport() {
    const today = new Date().toISOString().split('T')[0];
    const data = {
        meta: {
            title: "System Vulnerability Report",
            organization: "DecodeLabs Cyber Security Track",
            os: state.os,
            date: today,
            complianceScore: Object.values(state.audits).filter(v => v === 'pass').length,
            totalChecks: Object.keys(state.audits).length,
            cvssScore: parseFloat(elements.cvssScoreValue.textContent),
            severity: elements.cvssSeverityLabel.textContent
        },
        audits: state.audits,
        standardsMapping: {
            isoPct: elements.isoPct.textContent,
            socPct: elements.socPct.textContent,
            cisPct: elements.cisPct.textContent
        }
    };
    
    triggerFileDownload(JSON.stringify(data, null, 2), `Vulnerability_Report_${today}.json`, 'application/json');
}

// File download trigger helper
function triggerFileDownload(content, filename, contentType) {
    const a = document.createElement("a");
    const file = new Blob([content], { type: contentType });
    a.href = URL.createObjectURL(file);
    a.download = filename;
    a.click();
    URL.revokeObjectURL(a.href);
}

// Run application
window.onload = init;
