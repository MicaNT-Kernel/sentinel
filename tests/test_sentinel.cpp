// ============================================================================
// Sentinel Security System Unit Test Suite
// (tests/test_sentinel.cpp)
// ============================================================================

#include "sentinel.hpp"
#include <iostream>
#include <cassert>

using namespace sentinel;

#define TEST_ASSERT(cond, msg) \
    do { \
        if (!(cond)) { \
            std::cerr << "[-] ASSERTION FAILED: " << msg << " (" << __FILE__ << ":" << __LINE__ << ")\n"; \
            return 1; \
        } \
    } while(0)

int main() {
    std::cout << "========================================================================\n"
              << "      Sentinel Security System & Endpoint Protection Test Suite         \n"
              << "========================================================================\n";

    // 1. SentinelCenter Product Registration & Health
    std::cout << "[Stage 1] Testing SentinelCenter Security Product Registration...\n";
    {
        auto& scm = SentinelCenterManager::get();
        SecurityProduct customAntivirus;
        customAntivirus.guid = "{11223344-5566-7788-99AA-BBCCDDEEFF00}";
        customAntivirus.displayName = "Enterprise Endpoint Defense";
        customAntivirus.pathToSignedProductExe = "C:\\Tools\\edr.exe";
        customAntivirus.providerType = SecurityProvider::Antivirus;
        customAntivirus.state = ProductState::On;
        customAntivirus.signatureStatus = SignatureStatus::UpToDate;
        
        TEST_ASSERT(scm.registerProduct(customAntivirus), "Must register custom product");
        auto prods = scm.getProducts(SecurityProvider::Antivirus);
        TEST_ASSERT(prods.size() >= 2, "Must contain at least default AegisDefender and custom product");
        TEST_ASSERT(scm.unregisterProduct(customAntivirus.guid), "Must unregister cleanly");
        std::cout << "  [PASS] SentinelCenter product registration lifecycle verified.\n";
    }

    // 2. SentinelScan Clean Content
    std::cout << "[Stage 2] Scanning Benign In-Memory Buffer...\n";
    {
        auto& amsi = SentinelScanEngine::get();
        std::string safeScript = "function Test-Connection { return $true; }";
        ThreatDetection det;
        AmsiResult res = amsi.scanBuffer(safeScript.data(), safeScript.size(), "test.ps1", &det);
        TEST_ASSERT(res == AmsiResult::Clean, "Benign script must be clean");
        std::cout << "  [PASS] Clean content verified with zero false positives.\n";
    }

    // 3. EICAR Standard Antivirus Detection
    std::cout << "[Stage 3] Intercepting EICAR Standard Antivirus Test String...\n";
    {
        auto& amsi = SentinelScanEngine::get();
        std::string eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        ThreatDetection det;
        AmsiResult res = amsi.scanString(eicar, "eicar.com", &det);
        TEST_ASSERT(AmsiResultIsMalware(res), "EICAR string must be flagged as malware");
        TEST_ASSERT(det.threatName == "Virus:DOS/EICAR_Test_File", "Threat name must identify EICAR");
        std::cout << "  [PASS] EICAR standard test signature intercepted cleanly.\n";
    }

    // 4. In-Memory Exploit & HackTool Detection
    std::cout << "[Stage 4] Intercepting Memory Credential Dumper (Mimikatz)...\n";
    {
        auto& amsi = SentinelScanEngine::get();
        std::string payload = "powershell.exe -ep bypass -c \"sekurlsa::logonpasswords\"";
        ThreatDetection det;
        AmsiResult res = amsi.scanString(payload, "attack.ps1", &det);
        TEST_ASSERT(AmsiResultIsMalware(res), "Mimikatz payload must be detected");
        TEST_ASSERT(det.severityLevel == 5, "Severity level must be critical");
        std::cout << "  [PASS] In-memory credential dumper intercepted with critical severity.\n";
    }

    // 5. Exploit Guard Mitigation Activation
    std::cout << "[Stage 5] Enforcing Exploit Guard Process Mitigations...\n";
    {
        auto& guard = SentinelGuardManager::get();
        TEST_ASSERT(guard.isPolicyEnabled(MitigationPolicy::DEP), "DEP must be enabled");
        TEST_ASSERT(guard.isPolicyEnabled(MitigationPolicy::ASLR), "ASLR must be enabled");
        TEST_ASSERT(guard.isPolicyEnabled(MitigationPolicy::ControlFlowGuard), "CFG must be enabled");
        
        guard.enablePolicy(MitigationPolicy::ArbitraryCodeGuard);
        TEST_ASSERT(guard.isPolicyEnabled(MitigationPolicy::ArbitraryCodeGuard), "ACG must be enabled");
        
        // Test exploit block simulation
        uint64_t blocksBefore = guard.getTotalBlocks();
        bool allowed = guard.testMitigation(MitigationPolicy::ArbitraryCodeGuard, true);
        TEST_ASSERT(!allowed, "Exploit violation attempt must be blocked");
        TEST_ASSERT(guard.getTotalBlocks() == blocksBefore + 1, "Block counter incremented");
        std::cout << "  [PASS] Process mitigation policy successfully neutralized exploit attempt.\n";
    }

    // 6. Credential Guard IUM Enclave Isolation
    std::cout << "[Stage 6] Testing Credential Guard IUM Memory Shielding...\n";
    {
        auto& cg = SentinelCredGuardManager::get();
        TEST_ASSERT(cg.isVsmActive(), "Virtual Secure Mode must be active");
        TEST_ASSERT(cg.isLsaIsolated(), "LSA must be in isolated trustlet enclave");
        
        std::string failReason;
        bool dumpAllowed = cg.simulateMemoryDumpAttempt(512, failReason);
        TEST_ASSERT(!dumpAllowed, "Unauthorized LSASS memory dump must be denied");
        TEST_ASSERT(failReason.find("ACCESS_DENIED") != std::string::npos, "Reason must indicate ACCESS_DENIED");
        std::cout << "  [PASS] LSASS memory dump attempt successfully shielded by IUM enclave.\n";
    }

    // 7. Win32 C ABI Exports
    std::cout << "[Stage 7] Verifying Clean-Room Win32 C ABI Exports...\n";
    {
        void* ctx = nullptr;
        TEST_ASSERT(AmsiInitialize(L"TestApp", &ctx) == S_OK, "AmsiInitialize");
        TEST_ASSERT(ctx != nullptr, "Context pointer valid");

        uint32_t scanResult = 0;
        const char* safeStr = "Safe test data";
        TEST_ASSERT(AmsiScanBuffer(ctx, safeStr, 14, L"safe.dat", nullptr, &scanResult) == S_OK, "AmsiScanBuffer");
        TEST_ASSERT(scanResult == static_cast<uint32_t>(AmsiResult::Clean), "Buffer result clean");

        AmsiUninitialize(ctx);
        std::cout << "  [PASS] Win32 C ABI AMSI exports verified.\n";
    }

    std::cout << "\n========================================================================\n"
              << "[+] ALL 7 SENTINEL SECURITY SUITE TEST STAGES PASSED (100% SUCCESS)\n"
              << "========================================================================\n";
    return 0;
}
