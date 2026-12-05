// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

#include "parallel.hpp"

#include <sched.h>

#include <algorithm>
#include <utility>

namespace tapir
{
    WorkerPool::WorkerPool(unsigned helpers)
    {
        threads_.reserve(helpers);
        for (unsigned i = 0; i < helpers; ++i)
            threads_.emplace_back([this](std::stop_token st) { HelperLoop(st); });
    }

    WorkerPool::~WorkerPool()
    {
        for (std::jthread &t : threads_)
            t.request_stop();
        wake_.notify_all();
        threads_.clear(); // joins
    }

    void WorkerPool::Work()
    {
        std::unique_lock lock(mutex_);
        while (next_ < count_ && !error_)
        {
            const std::size_t i = next_++;
            lock.unlock();
            try
            {
                (*task_)(i);
            }
            catch (...)
            {
                lock.lock();
                if (!error_)
                    error_ = std::current_exception();
                continue;
            }
            lock.lock();
        }
    }

    void WorkerPool::HelperLoop(std::stop_token st)
    {
        std::uint64_t seen = 0;
        for (;;)
        {
            {
                std::unique_lock lock(mutex_);
                if (!wake_.wait(lock, st, [&] { return generation_ != seen; }))
                    return; // asked to stop
                seen = generation_;
            }
            Work();
            std::lock_guard lock(mutex_);
            if (--busy_ == 0)
                idle_.notify_one();
        }
    }

    void WorkerPool::Run(std::size_t n, const std::function<void(std::size_t)> &task)
    {
        if (n == 0)
            return;
        std::lock_guard run(run_mutex_);
        if (threads_.empty() || n == 1)
        {
            for (std::size_t i = 0; i < n; ++i)
                task(i);
            return;
        }
        {
            std::lock_guard lock(mutex_);
            task_ = &task;
            count_ = n;
            next_ = 0;
            error_ = nullptr;
            busy_ = static_cast<unsigned>(threads_.size());
            ++generation_;
        }
        wake_.notify_all();
        Work();
        std::exception_ptr error;
        {
            // Every helper takes part in every job, if only to find nothing left,
            // so the job's state stays valid until the last of them is done.
            std::unique_lock lock(mutex_);
            idle_.wait(lock, [&] { return busy_ == 0; });
            task_ = nullptr;
            error = std::exchange(error_, nullptr);
        }
        if (error)
            std::rethrow_exception(error);
    }

    WorkerPool &StreamPool()
    {
        static WorkerPool pool([] {
            unsigned cores = std::thread::hardware_concurrency();
            cpu_set_t set;
            CPU_ZERO(&set);
            if (::sched_getaffinity(0, sizeof set, &set) == 0)
                cores = static_cast<unsigned>(CPU_COUNT(&set));
            return std::clamp(cores, 1u, 16u) - 1;
        }());
        return pool;
    }

} // namespace tapir
