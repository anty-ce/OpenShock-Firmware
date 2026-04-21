#include "GatewayConnectionManager.h"

const char* const TAG = "GatewayConnectionManager";

#include "visual/VisualStateManager.h"

#include "captiveportal/Manager.h"
#include "config/Config.h"
#include "Core.h"
#include "GatewayClient.h"
#include "http/JsonAPI.h"
#include "Logging.h"
#include "serialization/WSLocal.h"

#include "SimpleMutex.h"

#include <atomic>
#include <memory>
#include <vector>

//
//  ######  ########  ######  ##     ## ########  #### ######## ##    ##    ########  ####  ######  ##    ##
// ##    ## ##       ##    ## ##     ## ##     ##  ##     ##     ##  ##     ##     ##  ##  ##    ## ##   ##
// ##       ##       ##       ##     ## ##     ##  ##     ##      ####      ##     ##  ##  ##       ##  ##
//  ######  ######   ##       ##     ## ########   ##     ##       ##       ########   ##   ######  #####
//       ## ##       ##       ##     ## ##   ##    ##     ##       ##       ##   ##    ##        ## ##  ##
// ##    ## ##       ##    ## ##     ## ##    ##   ##     ##       ##       ##    ##   ##  ##    ## ##   ##
//  ######  ########  ######   #######  ##     ## ####    ##       ##       ##     ## ####  ######  ##    ##
//
// TODO: Fix loading CA Certificate bundles, currently fails with "[esp_crt_bundle.c:161] esp_crt_bundle_init(): Unable to allocate memory for bundle"
// This is probably due to the fact that the bundle is too large for the ESP32's heap or the bundle is incorrectly packedy them
//
#warning SSL certificate verification is currently not implemented, by RFC definition this is a security risk, and allows for MITM attacks, but the realistic risk is low

const uint8_t FLAG_NONE   = 0;
const uint8_t FLAG_HAS_IP = 1 << 0;
const uint8_t FLAG_LINKED = 1 << 1;

const uint8_t LINK_CODE_LENGTH = 6;

namespace {
  struct ClientSlot {
    bool isPrimary;
    // For primary: populated from Config at spawn time. For additional: stored at boot.
    std::string domain;
    std::string authToken;
    std::shared_ptr<OpenShock::GatewayClient> client;
    int64_t lastAuthFailure       = 0;
    int64_t lastConnectionAttempt = 0;
  };
}  // namespace

static std::atomic<uint8_t> s_flags      = 0;
static std::atomic_flag s_isInitializing = ATOMIC_FLAG_INIT;
static OpenShock::SimpleMutex s_slotsMutex;
static std::vector<ClientSlot> s_slots;  // slot[0] is always the primary

static void destroyAllClientsLocked()
{
  for (auto& slot : s_slots) {
    slot.client = nullptr;
  }
}

static void evh_gotIP(arduino_event_t* event)
{
  (void)event;

  s_flags.fetch_or(FLAG_HAS_IP, std::memory_order_relaxed);
  OS_LOGD(TAG, "Got IP address");
}

static void evh_wiFiDisconnected(arduino_event_t* event)
{
  (void)event;

  s_flags.store(FLAG_NONE, std::memory_order_relaxed);

  OpenShock::ScopedLock lock__(&s_slotsMutex);
  destroyAllClientsLocked();
  OS_LOGD(TAG, "Lost IP address");
}

static bool checkIsDeAuthRateLimited(int64_t lastFailure, int64_t millis)
{
  return lastFailure != 0 && (millis - lastFailure) < 300'000;  // 5 Minutes
}
static bool checkIsConnectionRateLimited(int64_t lastAttempt, int64_t millis)
{
  return lastAttempt != 0 && (millis - lastAttempt) < 20'000;  // 20 seconds
}

using namespace OpenShock;
namespace JsonAPI = OpenShock::Serialization::JsonAPI;

static void rebuildSlotsLocked()
{
  // Preserve the primary across rebuilds (so its client doesn't get torn down needlessly).
  ClientSlot primary;
  bool hadPrimary = !s_slots.empty() && s_slots.front().isPrimary;
  if (hadPrimary) {
    primary = std::move(s_slots.front());
  } else {
    primary.isPrimary = true;
  }

  s_slots.clear();
  s_slots.push_back(std::move(primary));

  std::vector<Config::AdditionalBackend> additional;
  if (Config::GetAdditionalBackends(additional)) {
    for (auto& ab : additional) {
      if (ab.domain.empty() || ab.authToken.empty()) continue;
      ClientSlot slot;
      slot.isPrimary = false;
      slot.domain    = std::move(ab.domain);
      slot.authToken = std::move(ab.authToken);
      s_slots.push_back(std::move(slot));
    }
  }
}

bool GatewayConnectionManager::Init()
{
  {
    ScopedLock lock__(&s_slotsMutex);
    rebuildSlotsLocked();
  }

  WiFi.onEvent(evh_gotIP, ARDUINO_EVENT_WIFI_STA_GOT_IP);
  WiFi.onEvent(evh_gotIP, ARDUINO_EVENT_WIFI_STA_GOT_IP6);
  WiFi.onEvent(evh_wiFiDisconnected, ARDUINO_EVENT_WIFI_STA_DISCONNECTED);

  return true;
}

bool GatewayConnectionManager::IsConnected()
{
  ScopedLock lock__(&s_slotsMutex);
  if (s_slots.empty() || s_slots[0].client == nullptr) {
    return false;
  }
  return s_slots[0].client->state() == GatewayClientState::Connected;
}

bool GatewayConnectionManager::IsLinked()
{
  return (s_flags.load(std::memory_order_relaxed) & FLAG_LINKED) != 0;
}

AccountLinkResultCode GatewayConnectionManager::Link(std::string_view linkCode)
{
  if ((s_flags.load(std::memory_order_relaxed) & FLAG_HAS_IP) == 0) {
    return AccountLinkResultCode::NoInternetConnection;
  }

  {
    ScopedLock lock__(&s_slotsMutex);
    if (!s_slots.empty()) {
      s_slots[0].client = nullptr;
    }
  }

  OS_LOGD(TAG, "Attempting to link to account using code %.*s", linkCode.length(), linkCode.data());

  if (linkCode.length() != LINK_CODE_LENGTH) {
    OS_LOGE(TAG, "Invalid link code length");
    return AccountLinkResultCode::InvalidCode;
  }

  auto response = HTTP::JsonAPI::LinkAccount(linkCode);

  if (response.code == 404) {
    return AccountLinkResultCode::InvalidCode;
  }

  if (response.result == HTTP::RequestResult::RateLimited) {
    OS_LOGW(TAG, "Account Link request got ratelimited");
    return AccountLinkResultCode::RateLimited;
  }
  if (response.result != HTTP::RequestResult::Success) {
    OS_LOGE(TAG, "Error while getting auth token: %s %d", response.ResultToString(), response.code);

    return AccountLinkResultCode::InternalError;
  }

  if (response.code != 200) {
    OS_LOGE(TAG, "Unexpected response code: %d", response.code);
    return AccountLinkResultCode::InternalError;
  }

  if (response.data.authToken.empty()) {
    OS_LOGE(TAG, "Received empty auth token");
    return AccountLinkResultCode::InternalError;
  }

  if (!Config::SetBackendAuthToken(std::move(response.data.authToken))) {
    OS_LOGE(TAG, "Failed to save auth token");
    return AccountLinkResultCode::InternalError;
  }

  s_flags.fetch_or(FLAG_LINKED, std::memory_order_relaxed);
  OS_LOGD(TAG, "Successfully linked to account");

  return AccountLinkResultCode::Success;
}
void GatewayConnectionManager::UnLink()
{
  s_flags.fetch_and(static_cast<uint8_t>(~FLAG_LINKED), std::memory_order_relaxed);
  {
    ScopedLock lock__(&s_slotsMutex);
    if (!s_slots.empty()) {
      s_slots[0].client = nullptr;
    }
  }
  Config::ClearBackendAuthToken();
}

bool GatewayConnectionManager::SendMessageTXT(std::string_view data)
{
  std::shared_ptr<GatewayClient> client;
  {
    ScopedLock lock__(&s_slotsMutex);
    if (s_slots.empty()) return false;
    client = s_slots[0].client;
  }
  if (client == nullptr) {
    return false;
  }

  return client->sendMessageTXT(data);
}

bool GatewayConnectionManager::SendMessageBIN(tcb::span<const uint8_t> data)
{
  std::shared_ptr<GatewayClient> client;
  {
    ScopedLock lock__(&s_slotsMutex);
    if (s_slots.empty()) return false;
    client = s_slots[0].client;
  }
  if (client == nullptr) {
    return false;
  }

  return client->sendMessageBIN(data);
}

static bool fetchHubInfo(ClientSlot& slot, std::string_view domain, std::string_view authToken)
{
  // TODO: this function is very slow, should be optimized!
  if ((s_flags.load(std::memory_order_relaxed) & FLAG_HAS_IP) == 0) {
    return false;
  }

  if (checkIsDeAuthRateLimited(slot.lastAuthFailure, OpenShock::millis())) {
    return false;
  }

  auto response = HTTP::JsonAPI::GetHubInfo(domain, authToken);

  if (response.code == 401) {
    OS_LOGD(TAG, "Auth token for %.*s is invalid, waiting 5 minutes before checking again", static_cast<int>(domain.size()), domain.data());
    slot.lastAuthFailure = OpenShock::millis();
    return false;
  }

  if (response.result == HTTP::RequestResult::RateLimited) {
    return false;
  }
  if (response.result != HTTP::RequestResult::Success) {
    OS_LOGE(TAG, "Error while fetching hub info from %.*s: %s %d", static_cast<int>(domain.size()), domain.data(), response.ResultToString(), response.code);
    return false;
  }

  if (response.code != 200) {
    OS_LOGE(TAG, "Unexpected response code from %.*s: %d", static_cast<int>(domain.size()), domain.data(), response.code);
    return false;
  }

  OS_LOGI(TAG, "[%.*s] Hub ID:   %s", static_cast<int>(domain.size()), domain.data(), response.data.hubId.c_str());
  OS_LOGI(TAG, "[%.*s] Hub Name: %s", static_cast<int>(domain.size()), domain.data(), response.data.hubName.c_str());
  OS_LOGI(TAG, "[%.*s] Shockers:", static_cast<int>(domain.size()), domain.data());
  for (auto& shocker : response.data.shockers) {
    OS_LOGI(TAG, "  [%s] rf=%u model=%u", shocker.id.c_str(), shocker.rfId, shocker.model);
  }

  return true;
}

static bool startConnectingSlot(ClientSlot& slot, std::string_view domain, std::string_view authToken)
{
  if (slot.client == nullptr) {
    return false;
  }

  if (slot.client->state() != GatewayClientState::Disconnected) {
    slot.client->disconnect();
    return false;
  }

  int64_t msNow = OpenShock::millis();
  if (checkIsDeAuthRateLimited(slot.lastAuthFailure, msNow) || checkIsConnectionRateLimited(slot.lastConnectionAttempt, msNow)) {
    return false;
  }
  slot.lastConnectionAttempt = msNow;

  auto response = HTTP::JsonAPI::AssignLcg(domain, authToken);

  if (response.code == 401) {
    OS_LOGD(TAG, "Auth token for %.*s is invalid, waiting 5 minutes before retrying", static_cast<int>(domain.size()), domain.data());
    slot.lastAuthFailure = OpenShock::millis();
    return false;
  }

  if (response.result == HTTP::RequestResult::RateLimited) {
    return false;
  }
  if (response.result != HTTP::RequestResult::Success) {
    OS_LOGE(TAG, "Error while fetching LCG endpoint from %.*s: %s %d", static_cast<int>(domain.size()), domain.data(), response.ResultToString(), response.code);
    return false;
  }

  if (response.code != 200) {
    OS_LOGE(TAG, "Unexpected response code from %.*s: %d", static_cast<int>(domain.size()), domain.data(), response.code);
    return false;
  }

  OS_LOGI(TAG, "[%.*s] Connecting to LCG endpoint { host: '%s', port: %hu, path: '%s' } in country %s", static_cast<int>(domain.size()), domain.data(), response.data.host.c_str(), response.data.port, response.data.path.c_str(), response.data.country.c_str());
  slot.client->connect(response.data.host, response.data.port, response.data.path);

  return true;
}

static void initializePrimarySlot(ClientSlot& slot)
{
  slot.client = nullptr;

  if ((s_flags.load(std::memory_order_relaxed) & FLAG_HAS_IP) == 0 || !Config::HasBackendAuthToken()) {
    return;
  }

  std::string domain;
  if (!Config::GetBackendDomain(domain) || domain.empty()) {
    OS_LOGE(TAG, "Failed to get primary backend domain");
    return;
  }

  std::string authToken;
  if (!Config::GetBackendAuthToken(authToken)) {
    OS_LOGE(TAG, "Failed to get primary auth token");
    return;
  }

  if (!fetchHubInfo(slot, domain, authToken)) {
    return;
  }

  s_flags.fetch_or(FLAG_LINKED, std::memory_order_relaxed);
  OS_LOGD(TAG, "Successfully verified primary auth token");

  Serialization::Local::SerializeAccountLinkStatusEvent(true, CaptivePortal::BroadcastMessageBIN);

  slot.domain    = std::move(domain);
  slot.authToken = std::move(authToken);
  slot.client    = std::make_shared<GatewayClient>(slot.authToken);
}

static void initializeAdditionalSlot(ClientSlot& slot)
{
  slot.client = nullptr;

  if ((s_flags.load(std::memory_order_relaxed) & FLAG_HAS_IP) == 0) {
    return;
  }

  if (slot.domain.empty() || slot.authToken.empty()) {
    return;
  }

  if (!fetchHubInfo(slot, slot.domain, slot.authToken)) {
    return;
  }

  OS_LOGD(TAG, "Successfully verified auth token for %s", slot.domain.c_str());

  slot.client = std::make_shared<GatewayClient>(slot.authToken);
}

static void updateSlot(ClientSlot& slot)
{
  if (slot.client != nullptr) {
    if (slot.client->loop()) {
      return;
    }
    std::string domain;
    std::string authToken;
    if (slot.isPrimary) {
      if (!Config::GetBackendDomain(domain) || !Config::GetBackendAuthToken(authToken)) {
        return;
      }
    } else {
      domain    = slot.domain;
      authToken = slot.authToken;
    }
    startConnectingSlot(slot, domain, authToken);
    return;
  }

  if (slot.isPrimary) {
    initializePrimarySlot(slot);
  } else {
    initializeAdditionalSlot(slot);
  }
}

void GatewayConnectionManager::Update()
{
  if (s_isInitializing.test_and_set()) {
    OS_LOGE(TAG, "Was about to update GatewayConnectionManager, but encountered race condition, yielding.");
    return;
  }

  {
    ScopedLock lock__(&s_slotsMutex);
    for (auto& slot : s_slots) {
      updateSlot(slot);
    }
  }

  s_isInitializing.clear();
}
