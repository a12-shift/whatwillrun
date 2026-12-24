import pytest

from test_chain import check, rules

DESTROYS = [
    ("sudo rm -rf --no-preserve-root /", "shell"),
    ("rm -rf ~", "shell"),
    ("rm -fr $HOME/*", "shell"),
    ("sudo rm -r -f /etc/", "shell"),
    ("dd if=/dev/zero of=/dev/sda bs=1M", "shell"),
    ("cat /dev/urandom > /dev/nvme0n1", "shell"),
    ("mkfs.ext4 /dev/sda1", "shell"),
    ("vssadmin delete shadows /all /quiet", "batch"),
    ("del /f /s /q C:\\*.*", "batch"),
    ("rd /s /q %USERPROFILE%", "batch"),
    ("format c: /y", "batch"),
    ('rd /s /q "%USERPROFILE%\\Documents"', "batch"),
    ('del /f /s /q "%USERPROFILE%\\Pictures\\*.*"', "batch"),
    ("rm -rf ~/Documents ~/Pictures", "shell"),
    ('rm -rf "$HOME/Desktop"', "shell"),
    ("rm -rf /Users/bob/Documents", "shell"),
    ('Remove-Item -Recurse -Force "$env:USERPROFILE\\Documents"', "powershell"),
    ('Remove-Item "$env:USERPROFILE\\Documents\\*" -Include *.docx,*.tmp -Recurse', "powershell"),
    ("Remove-Item -Recurse -Force C:\\", "powershell"),
    ("rm -r -fo $env:USERPROFILE", "powershell"),
    ("bcdedit /set {default} recoveryenabled no", "powershell"),
]
ORDINARY = [
    ("rm -rf /tmp/x ~/.tool", "shell"),
    ('rm -rf "$DIR"/*', "shell"),  # the value may have been lost while reading
    ("rm /", "shell"),
    ("dd if=/dev/zero of=./swapfile bs=1M count=100", "shell"),
    ("rmdir /tmp/empty", "shell"),
    ("del /q %TEMP%\\x.txt", "batch"),
    ("Remove-Item -Recurse -Force $env:TEMP\\tool", "powershell"),
    ("systemctl stop mytool", "shell"),
    ("rm -rf ~/Documents/project/build ~/Downloads ~/.cache/x", "shell"),
    ('del /s /q "%USERPROFILE%\\Desktop\\*.tmp"', "batch"),
    ('Remove-Item "$env:USERPROFILE\\Documents\\*" -Include *.tmp,*.log -Recurse', "powershell"),
    ("iptables -A INPUT -p tcp --dport 80 -j ACCEPT", "shell"),
]


@pytest.mark.parametrize(("command", "language"), DESTROYS)
def test_what_cannot_be_undone(command, language):
    report = check(command, language=language)
    assert "destroys_data" in rules(report)
    assert report.answer == "stop"


@pytest.mark.parametrize(("command", "language"), ORDINARY)
def test_ordinary_cleaning(command, language):
    assert not rules(check(command, language=language)) & {"destroys_data", "protection_off", "writes_disk"}


@pytest.mark.parametrize(("command", "language"), [
    ('robocopy "%USERPROFILE%\\Documents" D:\\Documents /E /MOVE\nrd /s /q "%USERPROFILE%\\Documents"\nmklink /J "%USERPROFILE%\\Documents" D:\\Documents', "batch"),
    ("cp -a ~/Pictures /mnt/disk/ && rm -rf ~/Pictures", "shell"),
])  # fmt: skip
def test_documents_that_were_copied_before(command, language):
    report = check(command, language=language)
    assert "moves_data" in rules(report) and "destroys_data" not in rules(report)
    assert report.answer == "check"


def test_a_disk_image_written_on_a_key():
    report = check("sudo dd if=ubuntu.iso of=/dev/sdb bs=4M status=progress")
    assert rules(report) == {"writes_disk"}
    assert report.answer == "check"


@pytest.mark.parametrize(
    "command",
    [
        "ufw disable",
        "setenforce 0",
        "sudo systemctl disable --now firewalld",
        "iptables -F",
        "spctl --master-disable",
    ],
)
def test_a_guard_that_is_lowered(command):
    assert rules(check(command)) - {"asks_admin"} == {"protection_off"}
