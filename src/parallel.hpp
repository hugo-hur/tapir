// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// parallel.hpp — a fixed set of helper threads for work that splits into
// independent pieces, such as sealing or opening the frames of a batch.
//
// Run(n, task) calls task(0) .. task(n - 1), each once, spread over the
// helpers and the calling thread, and returns when all are done. The pieces
// must not depend on each other; anything that has to happen in order is done
// by the caller afterwards.

#ifndef TAPIR_PARALLEL_HPP
#define TAPIR_PARALLEL_HPP

#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <mutex>
#include <thread>
#include <vector>

namespace tapir
{
    class WorkerPool
    {
    public:
        // `helpers` threads besides the caller of Run; 0 runs everything on the caller.
        explicit WorkerPool(unsigned helpers);
        ~WorkerPool();
        WorkerPool(const WorkerPool &) = delete;
        WorkerPool &operator=(const WorkerPool &) = delete;

        unsigned helpers() const noexcept { return static_cast<unsigned>(threads_.size()); }

        // Calls task(i) for every i below n and waits for all of them. If a task
        // throws, the remaining pieces are skipped where they have not started
        // and the first exception is rethrown here. One Run at a time: calls from
        // several threads take turns.
        void Run(std::size_t n, const std::function<void(std::size_t)> &task);

    private:
        void Work(); // take pieces of the current job until none are left
        void HelperLoop(std::stop_token st);

        std::mutex run_mutex_; // one job at a time

        std::mutex mutex_;
        std::condition_variable_any wake_;  // a new job, or stop
        std::condition_variable idle_;      // a helper finished its share of the job
        std::uint64_t generation_ = 0;      // counts jobs, so a helper takes each one once
        const std::function<void(std::size_t)> *task_ = nullptr;
        std::size_t count_ = 0;
        std::size_t next_ = 0;             // next piece to hand out
        unsigned busy_ = 0;                // helpers still working on the job
        std::exception_ptr error_;

        std::vector<std::jthread> threads_;
    };

    // The pool the encrypted tape stream uses: one helper per further core the
    // process may run on, at most 15.
    WorkerPool &StreamPool();

} // namespace tapir

#endif // TAPIR_PARALLEL_HPP
