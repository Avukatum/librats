#pragma once

#include "librats/util/rats_export.h"
#include <string>
#include <iostream>
#include <mutex>
#include <sstream>
#include <chrono>
#include <iomanip>
#include <cstdint>
#include <fstream>
#include <atomic>
#include <algorithm>
#include <filesystem>
#include <system_error>
#include "librats/util/fs.h"

#ifdef _WIN32
    // Include winsock2.h before windows.h: winsock2 defines _WINSOCKAPI_, which
    // stops windows.h from pulling in the legacy winsock.h. Without this a TU that
    // includes this header before a socket header (e.g. core/socket.h) gets
    // winsock.h first and then a wall of winsock.h/winsock2.h redefinition errors
    // under MSVC.
    #include <winsock2.h>
    #include <windows.h>
    #include <io.h>
    #define isatty _isatty
    #define fileno _fileno
    // Undefine Windows ERROR macro to avoid conflicts with our enum
    #ifdef ERROR
        #undef ERROR
    #endif
#else
    #include <unistd.h>
    #if defined(__ANDROID__)
        #include <android/log.h>
    #endif
#endif

namespace librats {

enum class LogLevel {
    DEBUG = 0,
    INFO = 1,
    WARN = 2,
    ERROR = 3
};

class RATS_API Logger {
public:
    // Singleton pattern - implementation in logger.cpp to ensure single instance across TUs
    static Logger& getInstance();
    
    // Delete copy constructor and assignment operator
    Logger(const Logger&) = delete;
    Logger& operator=(const Logger&) = delete;
    
    // Set the minimum log level
    void set_log_level(LogLevel level) {
        std::lock_guard<std::mutex> lock(mutex_);
        min_level_.store(level, std::memory_order_relaxed);
    }

    // Current minimum level (lock-free).
    LogLevel get_log_level() const {
        return min_level_.load(std::memory_order_relaxed);
    }

    // True if a message at `level` would be emitted. Cheap and lock-free, so the LOG_*
    // macros can gate message construction on it and skip formatting work — string
    // building, id-to-hex conversions — that would otherwise be built and thrown away.
    bool is_enabled(LogLevel level) const {
        return level >= min_level_.load(std::memory_order_relaxed);
    }
    
    // Independent INFO-level detail for temporary metadata jobs. Standalone
    // librats retains its original detail unless the application opts out.
    void set_metadata_detail_enabled(bool enabled) {
        metadata_detail_.store(enabled, std::memory_order_relaxed);
    }
    bool metadata_detail_enabled() const {
        return metadata_detail_.load(std::memory_order_relaxed);
    }
    void set_buffered_file_logging(bool enabled) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (log_file_.is_open()) log_file_.flush();
        buffered_file_ = enabled;
    }
    void flush() {
        std::lock_guard<std::mutex> lock(mutex_);
        if (log_file_.is_open()) log_file_.flush();
        last_flush_ = std::chrono::steady_clock::now();
    }

    // Enable/disable colors
    void set_colors_enabled(bool enabled) {
        std::lock_guard<std::mutex> lock(mutex_);
        colors_enabled_ = enabled;
    }
    
    // Enable/disable timestamps
    void set_timestamps_enabled(bool enabled) {
        std::lock_guard<std::mutex> lock(mutex_);
        timestamps_enabled_ = enabled;
    }
    
    // Console logging configuration
    void set_console_logging_enabled(bool enabled) {
        std::lock_guard<std::mutex> lock(mutex_);
        console_logging_enabled_ = enabled;
    }
    
    bool is_console_logging_enabled() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return console_logging_enabled_;
    }
    
    // File logging configuration
    void set_file_logging_enabled(bool enabled) {
        std::lock_guard<std::mutex> lock(mutex_);
        file_logging_enabled_ = enabled;
        if (enabled && !log_file_path_.empty()) {
            open_log_file();
        } else if (!enabled) {
            close_log_file();
        }
    }
    
    void set_log_file_path(const std::string& path) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (log_file_path_ != path) {
            rotation_next_ = -1;
            rotation_retry_at_ = {};
            open_retry_at_ = {};
            rotation_notice_.clear();
            rotation_had_error_ = false;
        }
        log_file_path_ = path;
        if (file_logging_enabled_) {
            close_log_file();
            open_log_file();
        }
    }
    
    void set_log_rotation_size(size_t max_size_bytes) {
        std::lock_guard<std::mutex> lock(mutex_);
        max_log_file_size_ = max_size_bytes;
    }
    
    void set_log_retention_count(int count) {
        std::lock_guard<std::mutex> lock(mutex_);
        max_log_files_ = count;
    }
    
    // Rotate on startup configuration
    void set_rotate_on_startup(bool enabled) {
        std::lock_guard<std::mutex> lock(mutex_);
        rotate_on_startup_ = enabled;
    }
    
    bool is_rotate_on_startup_enabled() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return rotate_on_startup_;
    }
    
    // Get current file logging status
    bool is_file_logging_enabled() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return file_logging_enabled_;
    }
    
    std::string get_log_file_path() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return log_file_path_;
    }
    
    // Main logging function
    void log(LogLevel level, const std::string& module, const std::string& message) {
        std::lock_guard<std::mutex> lock(mutex_);

        if (level < min_level_.load(std::memory_order_relaxed)) {
            return;
        }

#if defined(__ANDROID__)
        // An Android app's stdout/stderr are discarded by default, so the cout/cerr
        // sink below is invisible in logcat. Route console output through the platform
        // logger instead: logcat supplies its own timestamp, level and coloring, so the
        // bare message goes out under the module name as the tag. The file sink is
        // unaffected and stays identical to every other platform.
        if (console_logging_enabled_) {
            __android_log_print(get_android_priority(level),
                                module.empty() ? "librats" : module.c_str(),
                                "%s", message.c_str());
        }
        if (file_logging_enabled_) {
            write_to_file(level, module, message);
        }
        return;
#endif

        // Do not format a console line when there is no console sink.
        if (console_logging_enabled_) {
        std::ostringstream console_oss;
        
        // Add timestamp if enabled
        if (timestamps_enabled_) {
            auto now = std::chrono::system_clock::now();
            auto time_t = std::chrono::system_clock::to_time_t(now);
            auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                now.time_since_epoch()) % 1000;
            
            struct tm local_tm;
#ifdef _WIN32
            localtime_s(&local_tm, &time_t);
#else
            local_tm = *std::localtime(&time_t);
#endif
            console_oss << "[" << std::put_time(&local_tm, "%H:%M:%S");
            console_oss << "." << std::setfill('0') << std::setw(3) << ms.count() << "] ";
        }
        
        // Add colored log level
        if (colors_enabled_ && is_terminal_) {
            console_oss << get_color_code(level) << "[" << get_level_string(level) << "]" << get_reset_code();
        } else {
            console_oss << "[" << get_level_string(level) << "]";
        }
        
        // Add colored module tag
        if (!module.empty()) {
            if (colors_enabled_ && is_terminal_) {
                console_oss << " " << get_module_color(module) << "[" << module << "]" << get_reset_code();
            } else {
                console_oss << " [" << module << "]";
            }
        }
        
        // Add message
        console_oss << " " << message << std::endl;
        
        // Output to appropriate console stream (if console logging is enabled)
        if (console_logging_enabled_) {
            if (level >= LogLevel::ERROR) {
                std::cerr << console_oss.str();
                std::cerr.flush();
            } else {
                std::cout << console_oss.str();
                std::cout.flush();
            }
        }
        
        }
        // Also write to file if file logging is enabled
        if (file_logging_enabled_) {
            write_to_file(level, module, message);
        }
    }

private:
    Logger() : min_level_(LogLevel::INFO), colors_enabled_(true), timestamps_enabled_(true),
               console_logging_enabled_(true), file_logging_enabled_(false), 
               max_log_file_size_(10 * 1024 * 1024), max_log_files_(5), current_file_size_(0),
               rotate_on_startup_(false), startup_rotation_done_(false) {
        // Check if we're outputting to a terminal
        is_terminal_ = isatty(fileno(stdout));
        
        // On Windows, enable ANSI color codes
#ifdef _WIN32
        if (is_terminal_) {
            HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
            DWORD dwMode = 0;
            GetConsoleMode(hOut, &dwMode);
            dwMode |= ENABLE_VIRTUAL_TERMINAL_PROCESSING;
            SetConsoleMode(hOut, dwMode);
        }
#endif
    }
    
    ~Logger() {
        close_log_file();
    }
    
    std::string get_level_string(LogLevel level) {
        switch (level) {
            case LogLevel::DEBUG: return "DEBUG";
            case LogLevel::INFO:  return "INFO ";
            case LogLevel::WARN:  return "WARN ";
            case LogLevel::ERROR: return "ERROR";
            default: return "UNKNOWN";
        }
    }

#if defined(__ANDROID__)
    int get_android_priority(LogLevel level) {
        switch (level) {
            case LogLevel::DEBUG: return ANDROID_LOG_DEBUG;
            case LogLevel::INFO:  return ANDROID_LOG_INFO;
            case LogLevel::WARN:  return ANDROID_LOG_WARN;
            case LogLevel::ERROR: return ANDROID_LOG_ERROR;
            default: return ANDROID_LOG_INFO;
        }
    }
#endif
    
    std::string get_color_code(LogLevel level) {
        if (!colors_enabled_ || !is_terminal_) return "";
        
        switch (level) {
            case LogLevel::DEBUG: return "\033[36m";  // Cyan
            case LogLevel::INFO:  return "\033[32m";  // Green
            case LogLevel::WARN:  return "\033[33m";  // Yellow
            case LogLevel::ERROR: return "\033[31m";  // Red
            default: return "";
        }
    }
    
    std::string get_module_color(const std::string& module) {
        if (!colors_enabled_ || !is_terminal_) return "";
        
        // Generate hash for module name
        uint32_t hash = hash_string(module);
        
        // Map hash to a predefined set of nice, readable colors
        const char* colors[] = {
            "\033[35m",  // Magenta
            "\033[36m",  // Cyan
            "\033[94m",  // Bright Blue
            "\033[95m",  // Bright Magenta
            "\033[96m",  // Bright Cyan
            "\033[93m",  // Bright Yellow
            "\033[91m",  // Bright Red
            "\033[92m",  // Bright Green
            "\033[90m",  // Bright Black (Gray)
            "\033[37m",  // White
            "\033[34m",  // Blue
            "\033[33m",  // Yellow
            "\033[31m",  // Red
            "\033[32m",  // Green
            "\033[97m",  // Bright White
            "\033[38;5;208m", // Orange
            "\033[38;5;165m", // Pink
            "\033[38;5;141m", // Purple
            "\033[38;5;51m",  // Bright Turquoise
            "\033[38;5;226m", // Bright Yellow
            "\033[38;5;46m",  // Bright Green
            "\033[38;5;196m", // Bright Red
            "\033[38;5;21m",  // Bright Blue
            "\033[38;5;129m"  // Bright Purple
        };
        
        size_t color_count = sizeof(colors) / sizeof(colors[0]);
        return colors[hash % color_count];
    }
    
    // Simple hash function for strings
    uint32_t hash_string(const std::string& str) {
        uint32_t hash = 5381;
        for (char c : str) {
            hash = ((hash << 5) + hash) + c; // hash * 33 + c
        }
        return hash;
    }
    
    std::string get_reset_code() {
        if (!colors_enabled_ || !is_terminal_) return "";
        return "\033[0m";
    }
    
    // File logging methods
    void write_to_file(LogLevel level, const std::string& module, const std::string& message) {
        const auto now = std::chrono::steady_clock::now();
        if (!log_file_.is_open() && now >= open_retry_at_)
            open_log_file();
        if (!log_file_.is_open()) return;

        if (now >= rotation_retry_at_ &&
            (rotation_next_ >= 0 ||
             (max_log_file_size_ > 0 && current_file_size_ >= max_log_file_size_))) {
            rotate_log_files();
        }
        if (!log_file_.is_open()) return;

        if (!rotation_notice_.empty()) {
            const auto notice = format_file_line(LogLevel::WARN, "Logger", rotation_notice_);
            append_file_line(LogLevel::WARN, notice);
            rotation_notice_.clear();
        }
        append_file_line(level, format_file_line(level, module, message));
    }

    std::string format_file_line(LogLevel level, const std::string& module,
                                 const std::string& message) {
        std::ostringstream file_oss;
        
        // Add timestamp (always enabled for file logs)
        auto now = std::chrono::system_clock::now();
        auto time_t = std::chrono::system_clock::to_time_t(now);
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            now.time_since_epoch()) % 1000;
        
        struct tm local_tm;
#ifdef _WIN32
        localtime_s(&local_tm, &time_t);
#else
        local_tm = *std::localtime(&time_t);
#endif
        file_oss << "[" << std::put_time(&local_tm, "%Y-%m-%d %H:%M:%S");
        file_oss << "." << std::setfill('0') << std::setw(3) << ms.count() << "] ";
        
        // Add log level (no colors in file)
        file_oss << "[" << get_level_string(level) << "]";
        
        // Add module tag
        if (!module.empty()) {
            file_oss << " [" << module << "]";
        }
        
        // Add message
        file_oss << " " << message << std::endl;
        
        return file_oss.str();
    }

    void append_file_line(LogLevel level, const std::string& log_line) {
        log_file_ << log_line;
        const auto now_steady = std::chrono::steady_clock::now();
        if (!buffered_file_ || level >= LogLevel::WARN ||
            now_steady - last_flush_ >= std::chrono::seconds(1)) {
            log_file_.flush();
            last_flush_ = now_steady;
        }
        if (log_file_) {
            current_file_size_ += log_line.length();
#ifdef _WIN32
            // The text stream translates each LF to CRLF, including embedded LF.
            current_file_size_ += static_cast<size_t>(std::count(log_line.begin(), log_line.end(), '\n'));
#endif
        }
    }
    
    void open_log_file() {
        if (log_file_path_.empty()) return;
        
        close_log_file();
        
        // Create directory if it doesn't exist
        size_t last_slash = log_file_path_.find_last_of("/\\");
        if (last_slash != std::string::npos) {
            std::string dir_path = log_file_path_.substr(0, last_slash);
            if (!directory_exists(dir_path.c_str())) {
                create_directories(dir_path.c_str());
            }
        }
        
        // Perform rotation on startup if enabled and not yet done this session
        if (rotate_on_startup_ && !startup_rotation_done_) {
            // Check if the log file exists and has content
            if (file_exists(log_file_path_.c_str())) {
                std::ifstream check_file(log_file_path_, std::ios::binary | std::ios::ate);
                if (check_file.is_open() && check_file.tellg() > 0) {
                    check_file.close();
                    rotate_log_files_impl();
                }
            }
            startup_rotation_done_ = true;
        }
        
        log_file_.clear();
        log_file_.open(log_file_path_, std::ios::app);
        if (log_file_.is_open()) {
            // Physical bytes, not a text-mode stream position.
            std::error_code ec;
            const auto bytes = std::filesystem::file_size(log_file_path_, ec);
            if (!ec) {
                current_file_size_ = static_cast<size_t>(bytes);
            } else {
                log_file_.seekp(0, std::ios::end);
                const auto pos = log_file_.tellp();
                if (pos >= 0) current_file_size_ = static_cast<size_t>(pos);
            }
            open_retry_at_ = {};
        } else {
            open_retry_at_ = std::chrono::steady_clock::now() + std::chrono::seconds(5);
            std::cerr << "[Logger] Cannot reopen log file: " << log_file_path_ << '\n';
        }
    }
    
    void close_log_file() {
        if (log_file_.is_open()) {
            log_file_.close();
        }
        current_file_size_ = 0;
    }
    
    void rotate_log_files() {
        if (log_file_path_.empty() || max_log_files_ <= 0) return;
        
        close_log_file();
        rotate_log_files_impl();
        
        // Reopen the log file (new empty file)
        open_log_file();
    }
    
    // Do not skip a failed step: a retry resumes this shift, rather than
    // shifting an already shifted archive a second time and discarding history.
    void rotation_failed(const std::string& action, const std::error_code& ec) {
        rotation_retry_at_ = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        rotation_notice_ = "Log rotation deferred: " + action + ": " + ec.message();
        rotation_had_error_ = true;
        std::cerr << "[Logger] " << rotation_notice_ << '\n';
    }

    // Only regular files are eligible. Never remove a directory or a link.
    bool rotation_file(const std::string& path, bool& exists) {
        std::error_code ec;
        const auto status = std::filesystem::symlink_status(path, ec);
        if (ec == std::errc::no_such_file_or_directory ||
            (!ec && status.type() == std::filesystem::file_type::not_found)) {
            exists = false;
            return true;
        }
        if (ec || !std::filesystem::is_regular_file(status)) {
            rotation_failed("inspect " + path, ec ? ec :
                std::make_error_code(std::errc::invalid_argument));
            return false;
        }
        exists = true;
        return true;
    }

    // Internal rotation: close/open is owned by the caller. On failure keep the
    // active file and continue appending until the next bounded retry.
    void rotate_log_files_impl() {
        if (log_file_path_.empty() || max_log_files_ <= 0) return;
        if (rotation_next_ < 0) {
            rotation_count_ = max_log_files_;
            rotation_next_ = rotation_count_ - 1;
        }
        for (; rotation_next_ >= 0; --rotation_next_) {
            const int i = rotation_next_;
            const std::string from = i == 0 ? log_file_path_ :
                log_file_path_ + "." + std::to_string(i);
            const std::string to = log_file_path_ + "." + std::to_string(i + 1);
            bool source_exists = false, target_exists = false;
            if (!rotation_file(from, source_exists)) return;
            if (!source_exists) continue;
            if (!rotation_file(to, target_exists)) return;
            std::error_code ec;
            if (target_exists) {
                // Only the oldest archive is disposable. Other occupied
                // destinations mean a shift has not completed safely.
                if (i + 1 != rotation_count_) {
                    rotation_failed("destination already exists " + to,
                        std::make_error_code(std::errc::file_exists));
                    return;
                }
                std::filesystem::remove(to, ec);
                if (ec) {
                    rotation_failed("remove " + to, ec);
                    return;
                }
            }
            std::filesystem::rename(from, to, ec);
            if (ec) {
                rotation_failed("rename " + from + " -> " + to, ec);
                return;
            }
        }
        rotation_retry_at_ = {};
        if (rotation_had_error_) {
            rotation_notice_ = "Log rotation recovered";
            std::cerr << "[Logger] " << rotation_notice_ << '\n';
            rotation_had_error_ = false;
        }
    }

    mutable std::mutex mutex_;
    std::atomic<LogLevel> min_level_;
    std::atomic<bool> metadata_detail_{true};
    bool buffered_file_ = false;
    std::chrono::steady_clock::time_point last_flush_{};
    bool colors_enabled_;
    bool timestamps_enabled_;
    bool is_terminal_;
    
    // Console logging control
    bool console_logging_enabled_;
    
    // File logging members
    bool file_logging_enabled_;
    std::string log_file_path_;
    std::ofstream log_file_;
    size_t max_log_file_size_;
    int max_log_files_;
    size_t current_file_size_;
    int rotation_next_ = -1;
    int rotation_count_ = 0;
    bool rotation_had_error_ = false;
    std::chrono::steady_clock::time_point rotation_retry_at_{};
    std::chrono::steady_clock::time_point open_retry_at_{};
    std::string rotation_notice_;
    
    // Rotate on startup members
    bool rotate_on_startup_;
    bool startup_rotation_done_;  // Tracks if we've already done startup rotation for this session
};

} // namespace librats

// Convenience macros for easy logging.
//
// Each macro first checks is_enabled() — a lock-free level read — and only builds the
// message string when it would actually be emitted. This keeps a filtered-out log
// (e.g. a DEBUG line while running at INFO) down to a single atomic load, so hot-path
// logging costs nothing until the level is turned up. `message` is only evaluated when
// the level is enabled; keep it side-effect free.
#define RATS_LOG_AT(level_enum, module, message) \
    do { \
        if (librats::Logger::getInstance().is_enabled(level_enum)) { \
            std::ostringstream oss; \
            oss << message; \
            librats::Logger::getInstance().log(level_enum, module, oss.str()); \
        } \
    } while(0)

#define LOG_DEBUG(module, message) RATS_LOG_AT(librats::LogLevel::DEBUG, module, message)
#define LOG_INFO(module, message)  RATS_LOG_AT(librats::LogLevel::INFO,  module, message)
#define LOG_WARN(module, message)  RATS_LOG_AT(librats::LogLevel::WARN,  module, message)
#define LOG_ERROR(module, message) RATS_LOG_AT(librats::LogLevel::ERROR, module, message)

 
// Metadata-only high-volume events, independent of global DEBUG.
#define LOG_META_DETAIL(module, message) \
    do { if (librats::Logger::getInstance().metadata_detail_enabled()) { LOG_INFO(module, message); } } while (0)
