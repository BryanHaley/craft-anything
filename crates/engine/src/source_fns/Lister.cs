// Lists the functions C# files define, from Roslyn's syntax tree (parse only: no references or
// build needed). The one argument is a file with one path per line. For each function it prints
// `fn<TAB>path<TAB>name<TAB>first line<TAB>last line`; a file it can't read or that doesn't parse
// is `unread<TAB>path<TAB>why`. Used by Craft Anything's High accuracy check for C# rebuilds.
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

if (args.Length != 1)
{
    Console.Error.WriteLine("usage: Lister <file listing the .cs files, one per line>");
    return 2;
}
foreach (var path in File.ReadAllLines(args[0]).Select(l => l.Trim()).Where(l => l.Length > 0))
{
    string text;
    try
    {
        text = File.ReadAllText(path);
    }
    catch (Exception e)
    {
        Console.WriteLine($"unread\t{path}\t{Flat(e.Message)}");
        continue;
    }
    var tree = CSharpSyntaxTree.ParseText(text, path: path);
    var error = tree.GetDiagnostics().FirstOrDefault(d => d.Severity == DiagnosticSeverity.Error);
    if (error != null)
    {
        var at = error.Location.GetLineSpan().StartLinePosition.Line + 1;
        Console.WriteLine($"unread\t{path}\tline {at}: {Flat(error.GetMessage())}");
        continue;
    }
    foreach (var node in tree.GetRoot().DescendantNodes())
    {
        string? name = node switch
        {
            MethodDeclarationSyntax m when m.Body != null || m.ExpressionBody != null => m.Identifier.Text,
            ConstructorDeclarationSyntax c when c.Body != null || c.ExpressionBody != null => c.Identifier.Text,
            DestructorDeclarationSyntax d when d.Body != null || d.ExpressionBody != null => "~" + d.Identifier.Text,
            OperatorDeclarationSyntax o when o.Body != null || o.ExpressionBody != null => "operator " + o.OperatorToken.Text,
            ConversionOperatorDeclarationSyntax v when v.Body != null || v.ExpressionBody != null => "operator " + v.Type,
            LocalFunctionStatementSyntax l when l.Body != null || l.ExpressionBody != null => l.Identifier.Text,
            AccessorDeclarationSyntax a when a.Body != null || a.ExpressionBody != null => Accessor(a),
            _ => null,
        };
        if (name == null) continue;
        var span = tree.GetLineSpan(node.Span);
        Console.WriteLine($"fn\t{path}\t{name}\t{span.StartLinePosition.Line + 1}\t{span.EndLinePosition.Line + 1}");
    }
}
return 0;

// A property's or indexer's accessor: `Lives.get`, `this[].set`, an event's `Changed.add`.
static string Accessor(AccessorDeclarationSyntax a)
{
    var owner = a.Parent?.Parent switch
    {
        PropertyDeclarationSyntax p => p.Identifier.Text,
        IndexerDeclarationSyntax => "this[]",
        EventDeclarationSyntax e => e.Identifier.Text,
        _ => "",
    };
    return owner + "." + a.Keyword.Text;
}

static string Flat(string s) => s.Replace('\t', ' ').Replace('\r', ' ').Replace('\n', ' ');
