// Calls methods of a .NET assembly by reflection, for Craft Anything's managed_method_run tool and
// high accuracy mode's routine cases. Reads a request file, writes a result file:
//   request: {"assembly": "...", "search": ["dir"], "calls": [{"type": "Ns.Type", "method": "Name",
//             "args": [..], "fields": {"name": value}, "statics": {"Ns.Type::name": value},
//             "parameters": ["System.Int32"]}]}
//   result:  {"version": 1, "results": [{"returned": .., "out": [..], "fields": {..}} or
//             {"threw": "Type: message"} or {"error": "why it couldn't be called"}]}
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.Loader;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

static class Runner
{
    const BindingFlags All = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static | BindingFlags.Instance | BindingFlags.FlattenHierarchy;

    static readonly JsonSerializerOptions Options = new JsonSerializerOptions
    {
        IncludeFields = true,
        ReferenceHandler = ReferenceHandler.IgnoreCycles,
        MaxDepth = 16,
        NumberHandling = JsonNumberHandling.AllowNamedFloatingPointLiterals | JsonNumberHandling.AllowReadingFromString,
    };

    static int Main(string[] argv)
    {
        if (argv.Length != 2)
        {
            Console.Error.WriteLine("usage: Runner <request.json> <result.json>");
            return 2;
        }
        var request = JsonNode.Parse(File.ReadAllText(argv[0])) ?? new JsonObject();
        var path = Path.GetFullPath((string?)request["assembly"] ?? "");
        var dirs = new List<string> { Path.GetDirectoryName(path) ?? "." };
        foreach (var d in request["search"]?.AsArray() ?? new JsonArray())
        {
            if (d is not null) dirs.Add((string)d!);
        }
        AssemblyLoadContext.Default.Resolving += (context, name) =>
        {
            foreach (var d in dirs)
            {
                var p = Path.Combine(d, name.Name + ".dll");
                if (File.Exists(p)) return context.LoadFromAssemblyPath(p);
            }
            return null;
        };
        var results = new JsonArray();
        Assembly? assembly = null;
        string? loadError = null;
        try { assembly = AssemblyLoadContext.Default.LoadFromAssemblyPath(path); }
        catch (Exception e) { loadError = $"the assembly couldn't be loaded: {e.GetType().Name}: {e.Message}"; }
        foreach (var call in request["calls"]?.AsArray() ?? new JsonArray())
        {
            if (assembly is null || call is null)
            {
                results.Add(new JsonObject { ["error"] = loadError ?? "an empty call" });
                continue;
            }
            results.Add(RunOne(assembly, call));
        }
        File.WriteAllText(argv[1], new JsonObject { ["version"] = 1, ["results"] = results }.ToJsonString());
        return 0;
    }

    static Type[] TypesOf(Assembly a)
    {
        try { return a.GetTypes(); }
        catch (ReflectionTypeLoadException e) { return e.Types.Where(t => t is not null).Select(t => t!).ToArray(); }
    }

    static Type? FindType(Assembly a, string name)
    {
        var t = a.GetType(name, false);
        if (t is not null) return t;
        // ILSpy writes nested types as Outer.Inner; reflection names them Outer+Inner.
        return TypesOf(a).FirstOrDefault(x => x.FullName == name || x.FullName?.Replace('+', '.') == name || x.Name == name);
    }

    static object? Value(JsonNode? node, Type type)
    {
        if (type.IsByRef) type = type.GetElementType()!;
        return JsonSerializer.Deserialize(node?.ToJsonString() ?? "null", type, Options);
    }

    static JsonNode? Shown(object? value) => Shown(value, 0);

    // A struct (Unity's Vector3, Quaternion, Color…) by its fields only: its computed properties
    // (normalized, magnitude) recurse or lose nothing a field doesn't already hold.
    static JsonNode? Shown(object? value, int depth)
    {
        if (value is null) return null;
        var type = value.GetType();
        if (type.IsValueType && !type.IsPrimitive && !type.IsEnum && type != typeof(decimal) && depth < 8)
        {
            var fields = type.GetFields(BindingFlags.Public | BindingFlags.Instance);
            if (fields.Length > 0)
            {
                var o = new JsonObject();
                foreach (var f in fields) o[f.Name] = Shown(f.GetValue(value), depth + 1);
                return o;
            }
        }
        try { return JsonSerializer.SerializeToNode(value, type, Options); }
        catch (Exception) { return JsonValue.Create(value.ToString()); }
    }

    static void Set(Type type, object? target, string name, JsonNode? value)
    {
        var field = type.GetField(name, All);
        if (field is not null) { field.SetValue(target, Value(value, field.FieldType)); return; }
        var property = type.GetProperty(name, All) ?? throw new MissingMemberException(type.FullName, name);
        property.SetValue(target, Value(value, property.PropertyType));
    }

    static JsonNode RunOne(Assembly assembly, JsonNode call)
    {
        try
        {
            var typeName = (string?)call["type"] ?? "";
            var methodName = (string?)call["method"] ?? "";
            var args = call["args"]?.AsArray() ?? new JsonArray();
            var type = FindType(assembly, typeName);
            if (type is null) return new JsonObject { ["error"] = $"there's no type {typeName}" };
            var wanted = call["parameters"]?.AsArray().Select(p => (string?)p).ToList();
            var candidates = type.GetMethods(All).Where(m => m.Name == methodName && m.GetParameters().Length == args.Count && !m.ContainsGenericParameters)
                .Where(m => wanted is null || m.GetParameters().Select(p => p.ParameterType.FullName ?? p.ParameterType.Name).SequenceEqual(wanted))
                .ToList();
            if (candidates.Count == 0)
            {
                var names = type.GetMethods(All).Where(m => m.Name == methodName).Select(m => $"({string.Join(", ", m.GetParameters().Select(p => p.ParameterType.FullName))})");
                return new JsonObject { ["error"] = $"{typeName} has no method {methodName} taking {args.Count} arguments; it has {string.Join(" ", names)}" };
            }
            if (candidates.Count > 1)
            {
                var shapes = candidates.Select(m => $"[{string.Join(", ", m.GetParameters().Select(p => "\"" + p.ParameterType.FullName + "\""))}]");
                return new JsonObject { ["error"] = $"{methodName} has {candidates.Count} overloads with {args.Count} arguments; say which in parameters: {string.Join(" or ", shapes)}" };
            }
            var method = candidates[0];
            foreach (var (key, value) in call["statics"]?.AsObject() ?? new JsonObject())
            {
                var at = key.LastIndexOf("::", StringComparison.Ordinal);
                var owner = at < 0 ? type : FindType(assembly, key[..at]) ?? throw new TypeLoadException(key[..at]);
                Set(owner, null, at < 0 ? key : key[(at + 2)..], value);
            }
            object? target = null;
            if (!method.IsStatic)
            {
                // An instance without running its constructor (a MonoBehaviour can't be made with new), then its fields.
                target = RuntimeHelpers.GetUninitializedObject(type);
                foreach (var (key, value) in call["fields"]?.AsObject() ?? new JsonObject()) Set(type, target, key, value);
            }
            var parameters = method.GetParameters();
            var values = parameters.Select((p, i) => Value(args[i], p.ParameterType)).ToArray();
            object? returned;
            try { returned = method.Invoke(target, values); }
            catch (TargetInvocationException e)
            {
                var inner = e.InnerException ?? e;
                return new JsonObject { ["threw"] = $"{inner.GetType().FullName}: {inner.Message}" };
            }
            var result = new JsonObject { ["returned"] = Shown(returned) };
            var outs = new JsonArray();
            for (var i = 0; i < parameters.Length; i++)
            {
                if (parameters[i].ParameterType.IsByRef) outs.Add(new JsonObject { ["index"] = i, ["value"] = Shown(values[i]) });
            }
            if (outs.Count > 0) result["out"] = outs;
            if (target is not null)
            {
                var fields = new JsonObject();
                foreach (var f in type.GetFields(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance))
                {
                    if (!f.Name.Contains('<')) fields[f.Name] = Shown(f.GetValue(target));
                }
                result["fields"] = fields;
            }
            return result;
        }
        catch (Exception e)
        {
            return new JsonObject { ["error"] = $"{e.GetType().Name}: {e.Message}" };
        }
    }
}
