#pragma once

namespace vehhook
{
    class UniqueHandle
    {
    public:
        UniqueHandle() noexcept;
        explicit UniqueHandle(HANDLE handle) noexcept;
        UniqueHandle(const UniqueHandle&) = delete;
        UniqueHandle& operator=(const UniqueHandle&) = delete;
        UniqueHandle(UniqueHandle&& other) noexcept;
        UniqueHandle& operator=(UniqueHandle&& other) noexcept;
        ~UniqueHandle();

        HANDLE Get() const noexcept;
        HANDLE Release() noexcept;
        void Reset(HANDLE handle = nullptr) noexcept;
        explicit operator bool() const noexcept;

    private:
        HANDLE handle_;
    };

    std::vector<DWORD> EnumerateProcessThreadIds();
    UniqueHandle DuplicateCurrentThreadHandle();
    UniqueHandle OpenThreadForContext(DWORD threadId);
}
