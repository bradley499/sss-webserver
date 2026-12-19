#pragma once

#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace sss::webserver
{
    /**
     * @brief Callback function type that generates an HTTP response body string.
     */
    using EndpointCallback = std::function<std::string()>;

    /**
     * @brief Configuration entry for a custom fallback endpoint.
     */
    struct Endpoint
    {
        /**
         * @brief Request path that triggers the callback when no matching file exists on disk.
         */
        std::string path;

        /**
         * @brief Predefined MIME content type sent in the HTTP Content-Type header.
         */
        std::string mime_type;

        /**
         * @brief Callback function that generates the HTTP response body. Worker threads can invoke this function concurrently.
         */
        EndpointCallback callback;
    };

    /**
     * @brief Embedded HTTP and HTTPS webserver running on a background thread.
     */
    class Webserver final
    {
    public:
        /**
         * @brief Construct an embedded webserver instance.
         * @param root_directory Local filesystem path to serve.
         * @param port Network port number. Must be between 1 and 65535.
         * @param host Host IP address or hostname for socket binding.
         * @param certificate_path Optional path to certificate file in PEM format for TLS encryption.
         * @param private_key_path Optional path to private key file in PEM format for TLS encryption.
         * @param endpoints Optional list of custom fallback endpoints used when no matching file exists on disk.
         * @throws std::invalid_argument If the port number is invalid or a custom endpoint configuration is invalid.
         * @throws std::runtime_error If paths are invalid or socket binding fails.
         */
        explicit Webserver(std::filesystem::path const &root_directory, int const port = 8080, std::string const &host = "127.0.0.1", std::filesystem::path const &certificate_path = {}, std::filesystem::path const &private_key_path = {}, std::vector<Endpoint> const &endpoints = {});

        /**
         * @brief Construct an embedded HTTP webserver instance with custom fallback endpoints.
         * @param root_directory Local filesystem path to serve.
         * @param endpoints List of custom fallback endpoints used when no matching file exists on disk.
         * @param port Network port number. Must be between 1 and 65535.
         * @param host Host IP address or hostname for socket binding.
         * @throws std::invalid_argument If the port number is invalid or a custom endpoint configuration is invalid.
         * @throws std::runtime_error If paths are invalid or socket binding fails.
         */
        explicit Webserver(std::filesystem::path const &root_directory, std::vector<Endpoint> const &endpoints, int const port = 8080, std::string const &host = "127.0.0.1");

        /**
         * @brief Destroy the Webserver instance and stop listener thread.
         */
        ~Webserver();

        Webserver(Webserver const &) = delete;
        Webserver &operator=(Webserver const &) = delete;
        Webserver(Webserver &&) = delete;
        Webserver &operator=(Webserver &&) = delete;

    private:
        /**
         * @brief Internal data container hiding third-party webserver members.
         */
        class Internal;

        /**
         * @brief Pointer to the internal webserver data.
         */
        std::unique_ptr<Internal> m_internal;
    };
} // namespace sss::webserver
