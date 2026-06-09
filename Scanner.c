/****************************************************************************
 * PROJECT NAME: Mini Vulnerability Scanner
 * AUTHOR      : Harsh Kumar
 * LANGUAGE    : C
 * DESCRIPTION : A simple network port scanner and software version auditor 
 * that generates a comprehensive vulnerability report.
 ****************************************************************************/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>

// 1. SOFTWARE VERSION CHECK FEATURE
void check_software_version(FILE *report) {
    char software_name[50];
    float current_version;
    float safe_version = 2.4; // Benchmark safe version

    printf("\n=========================================\n");
    printf("   STAGE 2: SOFTWARE VERSION AUDIT      \n");
    printf("=========================================\n");
    
    printf("Enter Software Name (e.g., Apache, Nginx): ");
    scanf("%s", software_name);
    printf("Enter Current Installed Version (e.g., 2.1): ");
    scanf("%f", &current_version);

    // Documenting in Report File
    fprintf(report, "--- SOFTWARE VERSION REPORT ---\n");
    fprintf(report, "Software Audited  : %s\n", software_name);
    fprintf(report, "Installed Version : %.1f\n", current_version);
    fprintf(report, "Minimum Safe Ver  : %.1f\n", safe_version);

    if (current_version < safe_version) {
        printf("\n[!] ALERT: %s version %.1f is OUTDATED!\n", software_name, current_version);
        printf("[!] Risk: High. Vulnerable to known exploits.\n");
        
        fprintf(report, "Status            : VULNERABLE (Outdated Software - High Risk)\n");
        fprintf(report, "Recommendation    : Immediately upgrade %s to version %.1f or higher.\n", software_name, safe_version);
    } else {
        printf("\n[+] SUCCESS: %s version %.1f is secure and up to date.\n", software_name, current_version);
        fprintf(report, "Status            : SECURE (Up to date)\n");
    }
}

// 2. NETWORK PORT SCANNING FEATURE
void scan_ports(char *ip, int start_port, int end_port, FILE *report) {
    printf("\n=========================================\n");
    printf("   STAGE 1: NETWORK PORT SCANNING       \n");
    printf("=========================================\n");
    printf("Scanning target IP: %s from port %d to %d...\n\n", ip, start_port, end_port);

    fprintf(report, "--- PORT SCANNING REPORT ---\n");
    fprintf(report, "Target IP Address : %s\n", ip);
    fprintf(report, "Port Range Scanned: %d - %d\n", start_port, end_port);
    fprintf(report, "Discovered Open Ports:\n");

    int open_ports_count = 0;

    for (int port = start_port; port <= end_port; port++) {
        // TCP Stream Socket create karna
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock < 0) {
            perror("Socket allocation failed");
            return;
        }

        // Server address structures configure karna
        struct sockaddr_in address;
        address.sin_family = AF_INET;
        address.sin_port = htons(port);
        inet_pton(AF_INET, ip, &address.sin_addr);

        // Connection request send karna (0 return matlab port active/open hai)
        if (connect(sock, (struct sockaddr *)&address, sizeof(address)) == 0) {
            printf("[+] Port %d is OPEN (Service detected)\n", port);
            fprintf(report, "  - Port %d : OPEN (Security Risk)\n", port);
            open_ports_count++;
        }
        
        close(sock); // Socket close karna important hai leaks se bachne ke liye
    }

    if (open_ports_count == 0) {
        printf("Scan completed. No open ports found in this range.\n");
        fprintf(report, "  - No open ports identified in the specified range.\n");
    } else {
        printf("\n[!] Scan finished. Total %d open ports found.\n", open_ports_count);
    }
}

// 3. MAIN APPLICATION ENGINE
int main() {
    char target_ip[50] = "127.0.0.1";
    int start_port, end_port;

    // Report File initialization
    FILE *report = fopen("vulnerability_report.txt", "w");
    if (report == NULL) {
        printf("Critical Error: Unable to generate report file!\n");
        return 1;
    }

    // Report Header Writing
    fprintf(report, "==================================================\n");
    fprintf(report, "       AUTOMATED VULNERABILITY SCANNER REPORT     \n");
    fprintf(report, "==================================================\n\n");

    // Terminal Welcome Banner
    printf("==================================================\n");
    printf("      MINI PROJECT: VULNERABILITY SCANNER (C)     \n");
    printf("==================================================\n");

    // Collecting User Inputs
    printf("Enter Target IP (Use '127.0.0.1' for Local Machine): ");
    scanf("%s", target_ip);
    printf("Enter Starting Port Number (e.g., 20): ");
    scanf("%d", &start_port);
    printf("Enter Ending Port Number (e.g., 100): ");
    scanf("%d", &end_port);

    // Executing Core Security Audit Modules
    scan_ports(target_ip, start_port, end_port, report);
    check_software_version(report);

    // Closing Report Stream
    fprintf(report, "\n==================================================\n");
    fprintf(report, "End of Security Analysis Report.\n");
    fclose(report);

    printf("\n==================================================\n");
    printf("[+] SUCCESS: Scan completed and exported!\n");
    printf("[+] Project Output Saved to: 'vulnerability_report.txt'\n");
    printf("==================================================\n");

    return 0;
}
