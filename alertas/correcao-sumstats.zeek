##! Correção de um defeito do Zeek (SumStats HLL_UNIQUE em cluster): o resultado
##! intermediário da junção perde a margem de erro/confiança e a junção seguinte falha
##! ("field value missing (SumStats::rv1$hll_error_margin)").
@load base/frameworks/sumstats

module SumStats;

## Completa a margem/confiança que faltar usando a do outro resultado (as duas
## contagens precisam ter os mesmos parâmetros para serem somadas).
function completar(alvo: SumStats::ResultVal, a: SumStats::ResultVal, b: SumStats::ResultVal)
	{
	if ( ! alvo?$card || alvo?$hll_error_margin )
		return;
	if ( a?$hll_error_margin )
		{ alvo$hll_error_margin = a$hll_error_margin; alvo$hll_confidence = a$hll_confidence; }
	else if ( b?$hll_error_margin )
		{ alvo$hll_error_margin = b$hll_error_margin; alvo$hll_confidence = b$hll_confidence; }
	}

hook compose_resultvals_hook(result: SumStats::ResultVal, rv1: SumStats::ResultVal, rv2: SumStats::ResultVal) &priority=10
	{
	completar(rv1, rv2, rv1);
	completar(rv2, rv1, rv2);
	}

hook compose_resultvals_hook(result: SumStats::ResultVal, rv1: SumStats::ResultVal, rv2: SumStats::ResultVal) &priority=-10
	{
	completar(result, rv1, rv2);
	}
