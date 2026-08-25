#include <cstdlib>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>

extern "C" char* altbase_monero_wallet_request(const char* request);
extern "C" void altbase_monero_wallet_free(char* value);

int main(int argc, char** argv) {
  const std::string restore = argc > 1 ? argv[1] : "999999999";
  const std::string request =
    "{\"id\":\"smoke\",\"method\":\"privacyLightWallet\",\"params\":{"
    "\"coin\":\"monero\",\"action\":\"snapshot\","
    "\"phrase\":\"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about\","
    "\"restoreStartHeight\":\"" + restore + "\"}}";
  auto* raw = altbase_monero_wallet_request(request.c_str());
  if (!raw) throw std::runtime_error("module returned no response");
  const std::string response(raw);
  altbase_monero_wallet_free(raw);
  if (response.find("\"ok\":true") == std::string::npos
      || response.find("\"code\":\"monero-native-wallet\"") == std::string::npos) {
    throw std::runtime_error("module smoke failed: " + response);
  }
  std::cout << response << '\n';
}
