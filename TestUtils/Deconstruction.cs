namespace TestUtils;

public static class Deconstruction {
	// All public overloads must return the same leading fields, regardless of arity.
	public static void AssertPrefixes(object source, int minimum, params object?[] expected) {
		var overloads = source.GetType().GetMethods()
			.Where(m => m.Name == "Deconstruct")
			.ToDictionary(m => m.GetParameters().Length);
		for (int count = minimum; count <= expected.Length; count++) {
			var actual = new object?[count];
			overloads[count].Invoke(source, actual);
			Xunit.Assert.Equal(expected[..count], actual);
		}
	}
}
