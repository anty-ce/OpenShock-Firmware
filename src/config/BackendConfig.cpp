#include "config/BackendConfig.h"

const char* const TAG = "Config::BackendConfig";

#include "config/internal/utils.h"
#include "Logging.h"

using namespace OpenShock::Config;

BackendConfig::BackendConfig()
  : domain(OPENSHOCK_API_DOMAIN)
  , authToken()
{
}

BackendConfig::BackendConfig(std::string_view domain, std::string_view authToken)
  : domain(domain)
  , authToken(authToken)
{
}

void BackendConfig::ToDefault()
{
  domain = OPENSHOCK_API_DOMAIN;
  authToken.clear();
  additionalBackends.clear();
}

bool BackendConfig::FromFlatbuffers(const Serialization::Configuration::BackendConfig* config)
{
  if (config == nullptr) {
    OS_LOGW(TAG, "Config is null, setting to default");
    ToDefault();
    return true;
  }

  Internal::Utils::FromFbsStr(domain, config->domain(), OPENSHOCK_API_DOMAIN);
  Internal::Utils::FromFbsStr(authToken, config->auth_token(), "");

  additionalBackends.clear();
  if (auto fbsList = config->additional_backends(); fbsList != nullptr) {
    additionalBackends.reserve(fbsList->size());
    for (const auto* entry : *fbsList) {
      if (entry == nullptr) continue;
      AdditionalBackend ab;
      Internal::Utils::FromFbsStr(ab.domain, entry->domain(), "");
      Internal::Utils::FromFbsStr(ab.authToken, entry->auth_token(), "");
      if (ab.domain.empty() || ab.authToken.empty()) continue;
      additionalBackends.push_back(std::move(ab));
    }
  }

  return true;
}

flatbuffers::Offset<OpenShock::Serialization::Configuration::BackendConfig> BackendConfig::ToFlatbuffers(flatbuffers::FlatBufferBuilder& builder, bool withSensitiveData) const
{
  auto domainOffset = builder.CreateString(domain);

  flatbuffers::Offset<flatbuffers::String> authTokenOffset;
  if (withSensitiveData) {
    authTokenOffset = builder.CreateString(authToken);
  } else {
    authTokenOffset = 0;
  }

  flatbuffers::Offset<flatbuffers::Vector<flatbuffers::Offset<Serialization::Configuration::AdditionalBackendConfig>>> additionalOffset = 0;
  if (!additionalBackends.empty()) {
    std::vector<flatbuffers::Offset<Serialization::Configuration::AdditionalBackendConfig>> entries;
    entries.reserve(additionalBackends.size());
    for (const auto& ab : additionalBackends) {
      auto d = builder.CreateString(ab.domain);
      flatbuffers::Offset<flatbuffers::String> t = 0;
      if (withSensitiveData) {
        t = builder.CreateString(ab.authToken);
      }
      entries.push_back(Serialization::Configuration::CreateAdditionalBackendConfig(builder, d, t));
    }
    additionalOffset = builder.CreateVector(entries);
  }

  return Serialization::Configuration::CreateBackendConfig(builder, domainOffset, authTokenOffset, additionalOffset);
}

bool BackendConfig::FromJSON(const cJSON* json)
{
  if (json == nullptr) {
    OS_LOGW(TAG, "Config is null, setting to default");
    ToDefault();
    return true;
  }

  if (cJSON_IsObject(json) == 0) {
    OS_LOGE(TAG, "json is not an object");
    return false;
  }

  Internal::Utils::FromJsonStr(domain, json, "domain", OPENSHOCK_API_DOMAIN);
  Internal::Utils::FromJsonStr(authToken, json, "authToken", "");

  return true;
}

cJSON* BackendConfig::ToJSON(bool withSensitiveData) const
{
  cJSON* root = cJSON_CreateObject();

  cJSON_AddStringToObject(root, "domain", domain.c_str());

  if (withSensitiveData) {
    cJSON_AddStringToObject(root, "authToken", authToken.c_str());
  }

  return root;
}
