#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <fstream>
#include <iostream>
#include <vector>
#include <string>
#include <iomanip>
#include <sstream>
#include <openssl/sha.h> // for hashing

extern "C" {

// Struct to store process info
struct ProcessInfo {
    DWORD pid;
    std::string name;
    float cpuUsage;     // Placeholder for future
    SIZE_T memoryUsage; 
    std::string hash;   // SHA256 hash of executable
};

// Simple signature database (known spyware hashes)
std::vector<std::string> knownHashes = {
    "abcd1234...", // Example SHA256 hash
    "efgh5678..."
};

// Function to calculate SHA256 of a file
std::string calculateSHA256(const std::string& filename) {
    std::ifstream file(filename, std::ios::binary);
    if(!file.is_open()) return "";

    SHA256_CTX sha256;
    SHA256_Init(&sha256);
    char buffer[8192];
    while(file.read(buffer, sizeof(buffer)))
        SHA256_Update(&sha256, buffer, file.gcount());
    SHA256_Update(&sha256, buffer, file.gcount());

    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256_Final(hash, &sha256);

    std::stringstream ss;
    for(int i = 0; i < SHA256_DIGEST_LENGTH; ++i)
        ss << std::hex << std::setw(2) << std::setfill('0') << (int)hash[i];

    return ss.str();
}

// Enumerate running processes
std::vector<ProcessInfo> enumerateProcesses() {
    std::vector<ProcessInfo> processes;

    HANDLE hProcessSnap;
    PROCESSENTRY32 pe32;
    hProcessSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if(hProcessSnap == INVALID_HANDLE_VALUE) return processes;

    pe32.dwSize = sizeof(PROCESSENTRY32);
    if(!Process32First(hProcessSnap, &pe32)) {
        CloseHandle(hProcessSnap);
        return processes;
    }

    do {
        ProcessInfo pInfo;
        pInfo.pid = pe32.th32ProcessID;
        pInfo.name = pe32.szExeFile;
        pInfo.cpuUsage = 0.0f;

        HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pInfo.pid);
        if(hProcess) {
            PROCESS_MEMORY_COUNTERS pmc;
            if(GetProcessMemoryInfo(hProcess, &pmc, sizeof(pmc))) {
                pInfo.memoryUsage = pmc.WorkingSetSize;
            }
            char path[MAX_PATH];
            if(GetModuleFileNameExA(hProcess, NULL, path, MAX_PATH)) {
                pInfo.hash = calculateSHA256(path);
            }
            CloseHandle(hProcess);
        }
        processes.push_back(pInfo);
    } while(Process32Next(hProcessSnap, &pe32));

    CloseHandle(hProcessSnap);
    return processes;
}

// Scan processes and log detected spyware
__declspec(dllexport) void startScan() {
    std::vector<ProcessInfo> processes = enumerateProcesses();
    std::ofstream log("scan_log.csv");
    log << "PID,ProcessName,MemoryUsage,Hash,Status\n";

    for(auto &p : processes) {
        std::string status = "Safe";
        for(auto &hash : knownHashes) {
            if(p.hash == hash) {
                status = "Malicious";
                break;
            }
        }
        log << p.pid << "," << p.name << "," << p.memoryUsage << "," << p.hash << "," << status << "\n";
    }
    log.close();
}

} // extern "C"
