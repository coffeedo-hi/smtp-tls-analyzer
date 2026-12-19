namespace SmtpTlsAnalyzer.Tests;

internal static class TestRunner
{
    public static int Main()
    {
        var tests = new List<(string Name, Func<Task> Action)>();
        tests.AddRange(ErrorAnalyzerTests.GetTests());
        tests.AddRange(TlsAndDnsWireTests.GetTests());
        tests.AddRange(MockSmtpIntegrationTests.GetTests());

        var passed = 0;
        var failed = 0;

        foreach (var (name, action) in tests)
        {
            try
            {
                action().GetAwaiter().GetResult();
                passed++;
                Console.WriteLine($"[PASS] {name}");
            }
            catch (Exception ex)
            {
                failed++;
                Console.WriteLine($"[FAIL] {name}");
                Console.WriteLine($"       {ex.Message}");
            }
        }

        Console.WriteLine();
        Console.WriteLine($"Total: {tests.Count}, Passed: {passed}, Failed: {failed}");
        return failed == 0 ? 0 : 1;
    }
}

internal static class Assert
{
    public static void True(bool condition, string message)
    {
        if (!condition)
            throw new InvalidOperationException($"Assert.True failed: {message}");
    }

    public static void False(bool condition, string message)
    {
        if (condition)
            throw new InvalidOperationException($"Assert.False failed: {message}");
    }

    public static void Equal<T>(T expected, T actual, string message)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new InvalidOperationException($"Assert.Equal failed ({message}): expected '{expected}', actual '{actual}'.");
    }

    public static void NotNull(object? value, string message)
    {
        if (value is null)
            throw new InvalidOperationException($"Assert.NotNull failed: {message}");
    }

    public static void Contains(string haystack, string needle, string message)
    {
        if (string.IsNullOrEmpty(haystack) || !haystack.Contains(needle, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException($"Assert.Contains failed ({message}): '{needle}' not found in '{haystack}'.");
    }
}
