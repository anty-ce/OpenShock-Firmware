#include "serial/command_handlers/common.h"

#include "config/Config.h"
#include "http/HTTPRequestManager.h"
#include "serialization/JsonAPI.h"
#include "util/StringUtils.h"

#include <esp_system.h>

#include <string>
#include <string_view>

const char* const TAG = "Serial::CommandHandlers::AdditionalBackends";

using namespace std::string_view_literals;

static std::string_view trimLeft(std::string_view s)
{
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) {
    s.remove_prefix(1);
  }
  return s;
}

static void printList()
{
  std::vector<OpenShock::Config::AdditionalBackend> backends;
  if (!OpenShock::Config::GetAdditionalBackends(backends)) {
    SERPR_ERROR("Failed to get additional backends");
    return;
  }

  if (backends.empty()) {
    SERPR_RESPONSE("AdditionalBackends|(none)");
    return;
  }

  for (const auto& b : backends) {
    std::size_t tokLen          = b.authToken.size();
    const char* tokPreviewStart = b.authToken.c_str();
    int previewLen              = static_cast<int>(tokLen > 6 ? 6 : tokLen);
    SERPR_RESPONSE("AdditionalBackend|%s|%.*s...(%u)", b.domain.c_str(), previewLen, tokPreviewStart, static_cast<unsigned>(tokLen));
  }
}

static bool validateDomainReachable(std::string_view domain)
{
  if (domain.length() + 40 >= OPENSHOCK_URI_BUFFER_SIZE) {
    SERPR_ERROR("Domain name too long, please try increasing the \"OPENSHOCK_URI_BUFFER_SIZE\" constant in source code");
    return false;
  }

  char uri[OPENSHOCK_URI_BUFFER_SIZE];
  sprintf(uri, "https://%.*s/1", static_cast<int>(domain.length()), domain.data());

  auto resp = OpenShock::HTTP::GetJSON<OpenShock::Serialization::JsonAPI::BackendVersionResponse>(
    uri,
    {
      {"Accept", "application/json"}
  },
    OpenShock::Serialization::JsonAPI::ParseBackendVersionJsonResponse,
    std::array<uint16_t, 2> {200}
  );

  if (resp.result != OpenShock::HTTP::RequestResult::Success) {
    SERPR_ERROR("Tried to connect to \"%.*s\", but failed with status [%d] (%s), refusing to save", static_cast<int>(domain.length()), domain.data(), resp.code, resp.ResultToString());
    return false;
  }

  return true;
}

static void handleList(std::string_view arg, bool isAutomated)
{
  (void)arg;
  (void)isAutomated;
  printList();
}

static void handleAdd(std::string_view arg, bool isAutomated)
{
  (void)isAutomated;

  arg = trimLeft(arg);
  auto sep = arg.find(' ');
  if (sep == std::string_view::npos) {
    SERPR_ERROR("Expected two arguments: <domain> <token>");
    return;
  }

  std::string_view domain = arg.substr(0, sep);
  std::string_view token  = trimLeft(arg.substr(sep + 1));

  if (domain.empty() || token.empty()) {
    SERPR_ERROR("Domain and token must not be empty");
    return;
  }

  if (!validateDomainReachable(domain)) {
    return;
  }

  if (!OpenShock::Config::AddAdditionalBackend(std::string(domain), std::string(token))) {
    SERPR_ERROR("Failed to save additional backend (duplicate of primary domain or save error)");
    return;
  }

  SERPR_SUCCESS("Saved additional backend, restarting...");
  esp_restart();
}

static void handleRemove(std::string_view arg, bool isAutomated)
{
  (void)isAutomated;

  arg = trimLeft(arg);
  if (arg.empty()) {
    SERPR_ERROR("Expected <domain> argument");
    return;
  }

  if (!OpenShock::Config::RemoveAdditionalBackend(arg)) {
    SERPR_ERROR("No additional backend with that domain");
    return;
  }

  SERPR_SUCCESS("Removed additional backend, restarting...");
  esp_restart();
}

static void handleClear(std::string_view arg, bool isAutomated)
{
  (void)arg;
  (void)isAutomated;

  if (!OpenShock::Config::ClearAdditionalBackends()) {
    SERPR_ERROR("Failed to clear additional backends");
    return;
  }

  SERPR_SUCCESS("Cleared additional backends, restarting...");
  esp_restart();
}

OpenShock::Serial::CommandGroup OpenShock::Serial::CommandHandlers::AdditionalBackendsHandler()
{
  auto group = OpenShock::Serial::CommandGroup("additionalbackends"sv);

  group.addCommand("list"sv, "List configured additional backends."sv, handleList);

  auto& addCommand = group.addCommand("add"sv, "Add (or update) an additional backend by domain and auth token."sv, handleAdd);
  addCommand.addArgument("domain"sv, "must be a string"sv, "api.myserver.example"sv);
  addCommand.addArgument("token"sv, "must be a string"sv, "mytoken"sv);

  auto& removeCommand = group.addCommand("remove"sv, "Remove an additional backend by domain."sv, handleRemove);
  removeCommand.addArgument("domain"sv, "must be a string"sv, "api.myserver.example"sv);

  group.addCommand("clear"sv, "Remove all additional backends."sv, handleClear);

  return group;
}
