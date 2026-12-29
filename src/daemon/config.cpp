// SPDX-License-Identifier: GPL-3.0-or-later
#include "config.h"

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>

namespace keyhold
{
Config Config::load()
{
    Config config;
    config.read("/usr/lib/keyhold/keyhold.conf");
    // by name, whatever the directory; a file in /etc takes the place of the one with the same name
    std::map<std::string, std::string> snippets;
    for (const std::string directory : {"/usr/lib/keyhold/conf.d", "/etc/keyhold/conf.d"}) {
        std::error_code error;
        for (const auto &entry : std::filesystem::directory_iterator(directory, error)) {
            if (entry.path().extension() == ".conf")
                snippets[entry.path().filename()] = entry.path();
        }
    }
    for (const auto &[name, path] : snippets)
        config.read(path);
    config.read("/etc/keyhold/keyhold.conf");
    return config;
}

bool Config::read(const std::string &path)
{
    std::ifstream in(path);
    if (!in)
        return false;
    const auto list = [](const std::string &value) {
        std::istringstream words(value);
        std::vector<std::string> result;
        for (std::string word; words >> word;)
            result.push_back(word);
        return result;
    };
    std::string line;
    while (std::getline(in, line)) {
        const size_t begin = line.find_first_not_of(" \t");
        const size_t equals = line.find('=');
        if (begin == std::string::npos || line[begin] == '#')
            continue;
        const std::string key = line.substr(begin, equals == std::string::npos ? equals : equals - begin);
        std::string value = equals == std::string::npos ? std::string() : line.substr(equals + 1);
        value.erase(value.find_last_not_of(" \t\r") + 1);
        if (key == "Backend" && value.find('/') == std::string::npos) {
            backend = value;
            backendFiles.clear(); // those of the one before
            backendUnit.clear();
        } else if (key == "BackendFiles")
            backendFiles = value;
        else if (key == "BackendUnit" && value.ends_with(".service") && value.find('/') == std::string::npos)
            backendUnit = value;
        else if (key == "BackendDirectory")
            backendDirectory = value;
        else if (key == "StateDirectory")
            stateDirectory = value;
        else if (key == "UnlockSocket")
            unlockSocket = value;
        else if (key == "AccountSocket")
            accountSocket = value;
        else if (key == "LoginStack")
            loginStack = value;
        else if (key == "Agents")
            agents = list(value);
        else if (key == "Wallets")
            wallets = list(value);
        else if (key == "Setups")
            setups = list(value);
        else if (key == "Unlockers")
            unlockers = list(value);
        else
            fprintf(stderr, "%s: %s is not understood\n", path.c_str(), key.c_str());
    }
    return true;
}

bool Config::loginAsks() const
{
    std::ifstream in(loginStack);
    if (!in)
        return true;
    std::string line;
    while (std::getline(in, line)) {
        std::istringstream words(line.substr(0, line.find('#')));
        std::string word;
        if (!(words >> word) || (word != "auth" && word != "-auth"))
            continue;
        bool ours = false;
        while (words >> word) {
            if (word.ends_with("pam_keyhold.so"))
                ours = true;
            else if (word == "prepare")
                ours = false;
        }
        if (ours)
            return true;
    }
    return false;
}
}
